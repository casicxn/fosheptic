using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record OrphanCandidate(
    string Path,
    long SizeBytes,
    DateTimeOffset LastModified,
    string Reason)
{
    public string FolderName { get; init; } = string.Empty;
    public string RootCategory { get; init; } = string.Empty;
}

internal sealed record OrphanDeleteResult(bool Success, string Message);

internal sealed class OrphanedAppScanner
{
    private const uint FoDelete = 0x0003;
    private const ushort FofSilent = 0x0004;
    private const ushort FofNoConfirmation = 0x0010;
    private const ushort FofAllowUndo = 0x0040;
    private const ushort FofNoErrorUi = 0x0400;

    internal static readonly HashSet<string> ProtectedFolderNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft",
        "Windows",
        "Packages",
        "Fosheptic",
        "Temp",
        "Programs",
        "NVIDIA",
        "NVIDIA Corporation",
        "AMD",
        "Intel",
        "Steam",
        "Common Files",
        "WindowsApps",
        "D3DSCache",
        "CrashDumps",
        "ConnectedDevicesPlatform",
        "PeerDistRepub",
        "Comms",
        "Diagnostics",
        "Publishers",
        "ElevatedDiagnostics",
        "History",
        "INetCache",
        "INetCookies",
        "Application Data",
        "Google",
        "Mozilla",
        "BraveSoftware",
        "Discord",
        "NuGet",
        "pip",
        "npm-cache",
        "npm",
        "dotnet",
        "Package Cache",
        "USOShared",
        "USOPrivate",
        "Identities",
        "VirtualStore",
        "System32",
        "SysWOW64",
        "WinSxS",
        "Program Files",
        "Program Files (x86)",
        "Users",
        "Desktop",
        "Documents",
        "Downloads",
        "AppData",
        "Local",
        "Roaming",
        "Low",
        "Cache",
        "Logs",
        "Drivers"
    };

    private readonly IReadOnlyList<(string RootCategory, string RootPath)>? _rootsOverride;
    private readonly IReadOnlyCollection<string>? _installedTokensOverride;

    internal OrphanedAppScanner(
        IReadOnlyList<(string RootCategory, string RootPath)>? rootsOverride = null,
        IReadOnlyCollection<string>? installedTokensOverride = null)
    {
        _rootsOverride = rootsOverride;
        _installedTokensOverride = installedTokensOverride;
    }

    internal List<OrphanCandidate> ScanOrphans()
    {
        var roots = _rootsOverride ?? GetDefaultRoots();
        var installedTokens = _installedTokensOverride is not null
            ? BuildNormalizedTokenSet(_installedTokensOverride)
            : ReadInstalledAppTokens();

        return ScanRoots(roots, installedTokens);
    }

    internal static List<OrphanCandidate> ScanRoots(
        IEnumerable<(string RootCategory, string RootPath)> roots,
        HashSet<string> installedNormalizedTokens)
    {
        var results = new List<OrphanCandidate>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var (category, rootPath) in roots)
        {
            if (string.IsNullOrWhiteSpace(rootPath) || !Directory.Exists(rootPath))
                continue;

            IEnumerable<string> subdirs;
            try
            {
                subdirs = Directory.EnumerateDirectories(rootPath);
            }
            catch
            {
                continue;
            }

            foreach (var dir in subdirs)
            {
                try
                {
                    if (!seenPaths.Add(dir))
                        continue;

                    var info = new DirectoryInfo(dir);
                    if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                        continue;

                    var folderName = info.Name;
                    if (IsProtectedFolderName(folderName))
                        continue;

                    if (MatchesInstalledToken(folderName, installedNormalizedTokens))
                        continue;

                    var (sizeBytes, fileCount, latestWriteUtc) = MeasureDirectoryStats(dir);
                    if (fileCount == 0 && sizeBytes == 0)
                    {
                        var lastWrite = info.LastWriteTimeUtc == DateTime.MinValue
                            ? DateTimeOffset.UtcNow
                            : new DateTimeOffset(DateTime.SpecifyKind(info.LastWriteTimeUtc, DateTimeKind.Utc));
                        results.Add(new OrphanCandidate(
                            dir,
                            0,
                            lastWrite,
                            $"Empty folder in {category} with no matching installed application in Uninstall registry")
                        {
                            FolderName = folderName,
                            RootCategory = category
                        });
                        continue;
                    }

                    var modified = latestWriteUtc > DateTime.MinValue
                        ? new DateTimeOffset(DateTime.SpecifyKind(latestWriteUtc, DateTimeKind.Utc))
                        : new DateTimeOffset(DateTime.SpecifyKind(info.LastWriteTimeUtc, DateTimeKind.Utc));

                    results.Add(new OrphanCandidate(
                        dir,
                        sizeBytes,
                        modified,
                        $"No matching installed application or publisher found in HKLM/HKCU Uninstall keys ({category})")
                    {
                        FolderName = folderName,
                        RootCategory = category
                    });
                }
                catch
                {
                    // Skip inaccessible directories.
                }
            }
        }

        return results
            .OrderByDescending(o => o.SizeBytes)
            .ThenBy(o => o.FolderName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    internal OrphanDeleteResult SafeDeleteOrphan(string path)
    {
        var allowedRoots = (_rootsOverride ?? GetDefaultRoots())
            .Select(r => r.RootPath)
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .ToList();

        return SafeDeleteOrphan(path, allowedRoots);
    }

    internal static OrphanDeleteResult SafeDeleteOrphan(string path, IEnumerable<string>? allowedRoots)
    {
        if (string.IsNullOrWhiteSpace(path))
            return new(false, "Target path is empty.");

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(path.Trim()).TrimEnd('\\', '/');
        }
        catch (Exception ex)
        {
            return new(false, $"Invalid path: {ex.Message}");
        }

        if (IsProtectedOrDisallowedPath(fullPath, allowedRoots))
            return new(false, "Protected or out-of-scope directory cannot be deleted.");

        if (!Directory.Exists(fullPath))
            return new(false, "Directory does not exist.");

        try
        {
            var attrs = File.GetAttributes(fullPath);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
                return new(false, "Symbolic links and junctions are skipped for safety.");
        }
        catch (Exception ex)
        {
            return new(false, $"Cannot inspect directory attributes: {ex.Message}");
        }

        if (!OperatingSystem.IsWindows())
            return new(false, "Recycle Bin deletion via SHFileOperationW is supported on Windows only.");

        var resultCode = MoveDirectoryToRecycleBin(fullPath);
        return resultCode == 0
            ? new(true, $"Moved '{Path.GetFileName(fullPath)}' to Recycle Bin.")
            : new(false, $"Recycle Bin move failed (SHFileOperation code 0x{resultCode:X}).");
    }

    internal static bool IsProtectedFolderName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return true;

        var trimmed = name.Trim();
        if (trimmed.StartsWith('.') || trimmed.StartsWith('{') || trimmed.StartsWith('$'))
            return true;

        if (ProtectedFolderNames.Contains(trimmed))
            return true;

        if (trimmed.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("Windows", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("Fosheptic", StringComparison.OrdinalIgnoreCase))
            return true;

        return false;
    }

    internal static bool IsProtectedOrDisallowedPath(string fullPath, IEnumerable<string>? allowedRoots)
    {
        if (string.IsNullOrWhiteSpace(fullPath) || fullPath.Length <= 3)
            return true;

        var norm = fullPath.Replace('/', '\\').TrimEnd('\\');
        var folderName = Path.GetFileName(norm);
        if (IsProtectedFolderName(folderName))
            return true;

        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrWhiteSpace(winDir) &&
            (norm.Equals(winDir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) ||
             norm.StartsWith(winDir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)))
            return true;

        var progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(progFiles) &&
            (norm.Equals(progFiles.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) ||
             norm.StartsWith(progFiles.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)))
            return true;

        var progFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (!string.IsNullOrWhiteSpace(progFilesX86) &&
            (norm.Equals(progFilesX86.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) ||
             norm.StartsWith(progFilesX86.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)))
            return true;

        var roots = (allowedRoots ?? GetDefaultRoots().Select(r => r.RootPath))
            .Where(r => !string.IsNullOrWhiteSpace(r))
            .Select(r => Path.GetFullPath(r).TrimEnd('\\'))
            .ToList();

        if (roots.Count == 0)
            return true;

        // Path must be an immediate child directory of one of the allowed roots.
        var parent = Path.GetDirectoryName(norm)?.TrimEnd('\\');
        if (string.IsNullOrWhiteSpace(parent))
            return true;

        return !roots.Any(r => string.Equals(r, parent, StringComparison.OrdinalIgnoreCase));
    }

    internal static string NormalizeToken(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        Span<char> buf = stackalloc char[Math.Min(raw.Length, 128)];
        var len = 0;
        foreach (var ch in raw)
        {
            if (char.IsLetterOrDigit(ch))
            {
                buf[len++] = char.ToLowerInvariant(ch);
                if (len == buf.Length) break;
            }
        }
        return new string(buf[..len]);
    }

    internal static HashSet<string> BuildNormalizedTokenSet(IEnumerable<string> rawTokens)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var token in rawTokens)
        {
            AddTokenAndParts(token, set);
        }
        return set;
    }

    private static bool MatchesInstalledToken(string folderName, HashSet<string> installedTokens)
    {
        var normFolder = NormalizeToken(folderName);
        if (normFolder.Length < 2)
            return true;

        if (installedTokens.Contains(normFolder))
            return true;

        if (normFolder.Length >= 4)
        {
            foreach (var tok in installedTokens)
            {
                if (tok.Length >= 4 &&
                    (tok.Contains(normFolder, StringComparison.Ordinal) ||
                     normFolder.Contains(tok, StringComparison.Ordinal)))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static IReadOnlyList<(string RootCategory, string RootPath)> GetDefaultRoots()
    {
        var list = new List<(string, string)>();
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roamingApp = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

        if (!string.IsNullOrWhiteSpace(localApp)) list.Add(("LocalAppData", localApp));
        if (!string.IsNullOrWhiteSpace(roamingApp)) list.Add(("RoamingAppData", roamingApp));
        if (!string.IsNullOrWhiteSpace(programData)) list.Add(("ProgramData", programData));
        return list;
    }

    private static HashSet<string> ReadInstalledAppTokens()
    {
        var tokens = new HashSet<string>(StringComparer.Ordinal);
        if (!OperatingSystem.IsWindows())
            return tokens;

        const string uninstallPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        const string wowUninstallPath = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

        ReadUninstallHive(Registry.LocalMachine, uninstallPath, tokens);
        ReadUninstallHive(Registry.LocalMachine, wowUninstallPath, tokens);
        ReadUninstallHive(Registry.CurrentUser, uninstallPath, tokens);

        return tokens;
    }

    private static void ReadUninstallHive(RegistryKey hive, string subKeyPath, HashSet<string> tokens)
    {
        try
        {
            using var root = hive.OpenSubKey(subKeyPath);
            if (root is null) return;

            foreach (var subName in root.GetSubKeyNames())
            {
                AddTokenAndParts(subName, tokens);
                try
                {
                    using var appKey = root.OpenSubKey(subName);
                    if (appKey is null) continue;

                    AddTokenAndParts(appKey.GetValue("DisplayName")?.ToString(), tokens);
                    AddTokenAndParts(appKey.GetValue("Publisher")?.ToString(), tokens);
                    AddPathSegments(appKey.GetValue("InstallLocation")?.ToString(), tokens);
                    AddPathSegments(appKey.GetValue("UninstallString")?.ToString(), tokens);
                    AddPathSegments(appKey.GetValue("DisplayIcon")?.ToString(), tokens);
                }
                catch
                {
                    // Skip unreadable uninstall subkey.
                }
            }
        }
        catch
        {
            // Skip inaccessible registry hive.
        }
    }

    private static void AddTokenAndParts(string? raw, HashSet<string> tokens)
    {
        if (string.IsNullOrWhiteSpace(raw)) return;
        var full = NormalizeToken(raw);
        if (full.Length >= 3)
            tokens.Add(full);

        foreach (var part in raw.Split([' ', '-', '_', '.', '(', ')', '[', ']', '/', '\\', ','], StringSplitOptions.RemoveEmptyEntries))
        {
            var norm = NormalizeToken(part);
            if (norm.Length >= 3)
                tokens.Add(norm);
        }
    }

    private static void AddPathSegments(string? rawPath, HashSet<string> tokens)
    {
        if (string.IsNullOrWhiteSpace(rawPath)) return;
        var cleaned = rawPath.Trim().Trim('"');
        foreach (var seg in cleaned.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (seg.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                AddTokenAndParts(Path.GetFileNameWithoutExtension(seg), tokens);
            else if (seg.Length >= 3 && !seg.Contains(':'))
                AddTokenAndParts(seg, tokens);
        }
    }

    private static (long Bytes, int FileCount, DateTime LatestWriteUtc) MeasureDirectoryStats(string dir)
    {
        try
        {
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
                return (0, 0, DateTime.MinValue);
        }
        catch
        {
            return (0, 0, DateTime.MinValue);
        }

        long total = 0;
        var count = 0;
        var latest = DateTime.MinValue;
        var opts = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint
        };
        try
        {
            foreach (var file in Directory.EnumerateFiles(dir, "*", opts))
            {
                try
                {
                    var fi = new FileInfo(file);
                    if ((fi.Attributes & FileAttributes.ReparsePoint) != 0)
                        continue;
                    total += fi.Length;
                    count++;
                    if (fi.LastWriteTimeUtc > latest)
                        latest = fi.LastWriteTimeUtc;
                }
                catch
                {
                    // Skip unreadable file.
                }
            }
        }
        catch
        {
            // Ignore enumeration failure.
        }
        return (total, count, latest);
    }

    private static int MoveDirectoryToRecycleBin(string fullPath)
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
            return SHFileOperationW(ref op);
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
