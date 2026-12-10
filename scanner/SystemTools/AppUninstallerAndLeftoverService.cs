using System.Diagnostics;
using System.Globalization;
using System.IO;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record InstalledProgramEntry(
    string DisplayName,
    string Publisher,
    string Version,
    string InstallLocation,
    string UninstallString,
    long EstimatedSizeKb);

internal sealed record LeftoverItemEntry(
    string Path,
    string Name,
    string Scope,
    long SizeBytes);

internal sealed record LeftoverCleanResult(
    int MovedCount,
    int FailedCount,
    long FreedBytes,
    IReadOnlyList<string> MovedPaths,
    IReadOnlyList<string> Errors);

internal sealed record UninstallerLaunchResult(
    bool Success,
    string Message);

internal sealed class AppUninstallerAndLeftoverService
{
    private static readonly string[] UninstallRegistryPaths =
    [
        @"Software\Microsoft\Windows\CurrentVersion\Uninstall",
        @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    ];

    private static readonly HashSet<string> ProtectedLeftoverNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Windows",
        "Microsoft",
        "Fosheptic",
        "System32",
        "Program Files",
        "Program Files (x86)",
        "Packages",
        "Temp",
        "Common Files",
        "WindowsApps"
    };

    private readonly string? _roamingAppDataOverride;
    private readonly string? _localAppDataOverride;
    private readonly string? _programDataOverride;
    private readonly Func<string, FindingCleanResult> _recycleMover;

    internal AppUninstallerAndLeftoverService(
        string? roamingAppDataOverride = null,
        string? localAppDataOverride = null,
        string? programDataOverride = null,
        Func<string, FindingCleanResult>? recycleMoverOverride = null)
    {
        _roamingAppDataOverride = roamingAppDataOverride;
        _localAppDataOverride = localAppDataOverride;
        _programDataOverride = programDataOverride;
        _recycleMover = recycleMoverOverride ?? FindingCleaner.MoveFindingToRecycleBin;
    }

    internal IReadOnlyList<InstalledProgramEntry> ListInstalledPrograms()
    {
        if (!OperatingSystem.IsWindows())
            return [];

        var results = new List<InstalledProgramEntry>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var root in new[] { Registry.LocalMachine, Registry.CurrentUser })
        {
            foreach (var subPath in UninstallRegistryPaths)
            {
                try
                {
                    using var parent = root.OpenSubKey(subPath);
                    if (parent is null) continue;

                    foreach (var keyName in parent.GetSubKeyNames())
                    {
                        try
                        {
                            using var sub = parent.OpenSubKey(keyName);
                            if (sub is null) continue;

                            var sysComp = sub.GetValue("SystemComponent");
                            if (sysComp is int sc && sc == 1)
                                continue;

                            var displayName = sub.GetValue("DisplayName")?.ToString()?.Trim();
                            var uninstallString = sub.GetValue("UninstallString")?.ToString()?.Trim();
                            if (string.IsNullOrWhiteSpace(displayName) || string.IsNullOrWhiteSpace(uninstallString))
                                continue;

                            var publisher = sub.GetValue("Publisher")?.ToString()?.Trim() ?? string.Empty;
                            var version = sub.GetValue("DisplayVersion")?.ToString()?.Trim() ?? string.Empty;
                            var installLocation = sub.GetValue("InstallLocation")?.ToString()?.Trim() ?? string.Empty;
                            var sizeKb = ParseEstimatedSizeKb(sub.GetValue("EstimatedSize"));

                            var dedupKey = $"{displayName}|{version}|{uninstallString}";
                            if (!seen.Add(dedupKey))
                                continue;

                            results.Add(new InstalledProgramEntry(
                                displayName,
                                publisher,
                                version,
                                installLocation,
                                uninstallString,
                                sizeKb));
                        }
                        catch
                        {
                            // Skip unreadable subkey.
                        }
                    }
                }
                catch
                {
                    // Skip unreadable registry branch.
                }
            }
        }

        return results
            .OrderBy(p => p.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    internal static UninstallerLaunchResult LaunchUninstaller(InstalledProgramEntry? entry)
    {
        if (entry is null || string.IsNullOrWhiteSpace(entry.UninstallString))
            return new UninstallerLaunchResult(false, "No uninstall command is registered for this program.");

        if (!OperatingSystem.IsWindows())
            return new UninstallerLaunchResult(false, "Launching uninstallers is supported on Windows only.");

        var (fileName, arguments) = SplitCommandLine(entry.UninstallString);
        if (string.IsNullOrWhiteSpace(fileName))
            return new UninstallerLaunchResult(false, "Unable to parse uninstaller executable path.");

        try
        {
            var expanded = Environment.ExpandEnvironmentVariables(fileName).Trim().Trim('"');
            if (expanded.Any(char.IsControl) || arguments.Any(char.IsControl))
                return new UninstallerLaunchResult(false, "Uninstaller command contains invalid control characters.");

            var resolvedExe = expanded.Equals("msiexec", StringComparison.OrdinalIgnoreCase) ||
                              expanded.Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase)
                ? Path.Combine(Environment.SystemDirectory, "msiexec.exe")
                : expanded;

            if (!Path.IsPathRooted(resolvedExe) || !File.Exists(resolvedExe))
                return new UninstallerLaunchResult(false, $"Uninstaller executable not found: '{resolvedExe}'.");

            var psi = new ProcessStartInfo
            {
                FileName = Path.GetFullPath(resolvedExe),
                Arguments = arguments,
                UseShellExecute = false
            };
            using var proc = Process.Start(psi);
            return proc is not null
                ? new UninstallerLaunchResult(true, $"Launched uninstaller for '{entry.DisplayName}'.")
                : new UninstallerLaunchResult(false, $"Failed to start uninstaller for '{entry.DisplayName}'.");
        }
        catch (Exception ex)
        {
            return new UninstallerLaunchResult(false, $"Could not launch uninstaller: {ex.Message}");
        }
    }

    internal IReadOnlyList<LeftoverItemEntry> ScanProgramLeftovers(string appName, string? installLocation = null)
    {
        if (string.IsNullOrWhiteSpace(appName) || appName.Trim().Length < 3)
            return [];

        var tokens = BuildMatchTokens(appName, installLocation);
        if (tokens.Count == 0)
            return [];

        var roaming = _roamingAppDataOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var local = _localAppDataOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var programData = _programDataOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

        var roots = new (string Scope, string Dir)[]
        {
            ("AppData\\Roaming", roaming),
            ("AppData\\Local", local),
            ("ProgramData", programData)
        };

        var results = new List<LeftoverItemEntry>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var (scope, rootDir) in roots)
        {
            if (string.IsNullOrWhiteSpace(rootDir) || !Directory.Exists(rootDir))
                continue;

            try
            {
                foreach (var dir in Directory.EnumerateDirectories(rootDir))
                {
                    var folderName = Path.GetFileName(dir);
                    if (!IsSafeLeftoverCandidate(folderName, dir))
                        continue;

                    if (!MatchesAnyToken(folderName, tokens))
                        continue;

                    if (!seen.Add(dir))
                        continue;

                    var size = MeasureDirectorySize(dir);
                    results.Add(new LeftoverItemEntry(dir, folderName, scope, size));
                }
            }
            catch
            {
                // Skip inaccessible root directory.
            }
        }

        if (!string.IsNullOrWhiteSpace(installLocation) &&
            Directory.Exists(installLocation) &&
            IsSafeLeftoverCandidate(Path.GetFileName(installLocation.TrimEnd('\\')), installLocation) &&
            seen.Add(installLocation))
        {
            var size = MeasureDirectorySize(installLocation);
            results.Add(new LeftoverItemEntry(
                installLocation,
                Path.GetFileName(installLocation.TrimEnd('\\')),
                "InstallLocation",
                size));
        }

        return results
            .OrderByDescending(l => l.SizeBytes)
            .ThenBy(l => l.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    internal LeftoverCleanResult CleanLeftoversToRecycleBin(IEnumerable<string> paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        var moved = 0;
        var failed = 0;
        long freed = 0;
        var movedPaths = new List<string>();
        var errors = new List<string>();

        foreach (var raw in paths.Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var norm = Path.GetFullPath(raw.Trim());
            var leaf = Path.GetFileName(norm.TrimEnd('\\'));
            if (!IsSafeLeftoverCandidate(leaf, norm))
            {
                failed++;
                errors.Add($"Blocked protected path: {norm}");
                continue;
            }

            var size = Directory.Exists(norm)
                ? MeasureDirectorySize(norm)
                : (File.Exists(norm) ? new FileInfo(norm).Length : 0L);

            var res = _recycleMover(norm);
            if (res.Success)
            {
                moved++;
                freed += size;
                movedPaths.Add(norm);
            }
            else
            {
                failed++;
                errors.Add(res.Message);
            }
        }

        return new LeftoverCleanResult(moved, failed, freed, movedPaths, errors);
    }

    internal static bool IsSafeLeftoverCandidate(string? folderName, string? fullPath)
    {
        if (string.IsNullOrWhiteSpace(folderName) || string.IsNullOrWhiteSpace(fullPath))
            return false;

        if (ProtectedLeftoverNames.Contains(folderName.Trim()))
            return false;

        string norm;
        try
        {
            norm = Path.GetFullPath(fullPath.Trim()).Replace('/', '\\').TrimEnd('\\');
        }
        catch
        {
            return false;
        }

        if (norm.Length <= 3 || norm.EndsWith(':'))
            return false;

        foreach (var blocked in ProtectedLeftoverNames)
        {
            if (norm.Equals($@"C:\{blocked}", StringComparison.OrdinalIgnoreCase) ||
                norm.EndsWith($@"\{blocked}", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private static List<string> BuildMatchTokens(string appName, string? installLocation)
    {
        var tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var cleanName = appName.Trim();
        if (cleanName.Length >= 3)
            tokens.Add(cleanName);

        // First meaningful word if >= 4 chars (e.g., "Discord 1.0" -> "Discord")
        var firstWord = cleanName.Split([' ', '-', '_', '('], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(firstWord) && firstWord.Length >= 4)
            tokens.Add(firstWord);

        if (!string.IsNullOrWhiteSpace(installLocation))
        {
            var leaf = Path.GetFileName(installLocation.Trim().TrimEnd('\\'));
            if (!string.IsNullOrWhiteSpace(leaf) && leaf.Length >= 4 && !ProtectedLeftoverNames.Contains(leaf))
                tokens.Add(leaf);
        }

        return tokens.ToList();
    }

    private static bool MatchesAnyToken(string folderName, IReadOnlyList<string> tokens)
    {
        foreach (var token in tokens)
        {
            if (folderName.Equals(token, StringComparison.OrdinalIgnoreCase) ||
                folderName.Contains(token, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static long MeasureDirectorySize(string dirPath)
    {
        long total = 0;
        try
        {
            var opts = new System.IO.EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true,
                AttributesToSkip = FileAttributes.ReparsePoint
            };
            foreach (var file in Directory.EnumerateFiles(dirPath, "*", opts))
            {
                try
                {
                    total += new FileInfo(file).Length;
                }
                catch
                {
                    // Ignore unreadable file.
                }
            }
        }
        catch
        {
            // Ignore unreadable directory.
        }
        return total;
    }

    private static long ParseEstimatedSizeKb(object? value)
    {
        if (value is null) return 0;
        try
        {
            return Convert.ToInt64(value, CultureInfo.InvariantCulture);
        }
        catch
        {
            return 0;
        }
    }

    internal static (string FileName, string Arguments) SplitCommandLine(string commandLine)
    {
        var trimmed = commandLine.Trim();
        if (trimmed.Length == 0)
            return (string.Empty, string.Empty);

        if (trimmed[0] == '"')
        {
            var endQuote = trimmed.IndexOf('"', 1);
            if (endQuote > 1)
            {
                var file = trimmed[1..endQuote].Trim();
                var args = trimmed[(endQuote + 1)..].Trim();
                return (file, args);
            }
        }

        var firstSpace = trimmed.IndexOf(' ');
        if (firstSpace < 0)
            return (trimmed, string.Empty);

        return (trimmed[..firstSpace].Trim(), trimmed[(firstSpace + 1)..].Trim());
    }
}
