using System.IO;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record AppCacheTargetSpec(string Id, string AppName, string Category, string Path);

internal sealed record AppCacheTarget(
    string Id,
    string AppName,
    string Category,
    string Path,
    int FileCount,
    long SizeBytes)
{
    public bool Exists { get; init; }
}

internal sealed record AppCacheCleanResult(
    long FreedBytes,
    int DeletedFiles,
    int SkippedLockedFiles,
    IReadOnlyList<string> CleanedTargetIds);

internal sealed class AppCacheCleaner
{
    private static readonly HashSet<string> AllowedCacheLeafNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Cache",
        "Cache_Data",
        "Code Cache",
        "GPUCache",
        "cache2",
        "CachedData",
        "CachedExtensionVSIXs",
        "npm-cache",
        "http-cache",
        "v3-cache",
        "cache"
    };

    private static readonly string[] ForbiddenSegments =
    [
        "Cookies",
        "Login Data",
        "History",
        "Bookmarks",
        "Web Data",
        "places.sqlite",
        "logins.json",
        "key4.db",
        "Local Storage",
        "Session Storage",
        "IndexedDB",
        "Sync Data",
        "Extension Cookies"
    ];

    private readonly string? _localAppDataOverride;
    private readonly string? _roamingAppDataOverride;
    private readonly string? _programDataOverride;
    private readonly string? _windowsDirOverride;
    private readonly IReadOnlyList<AppCacheTargetSpec>? _targetsOverride;

    internal AppCacheCleaner(
        string? localAppDataOverride = null,
        string? roamingAppDataOverride = null,
        string? programDataOverride = null,
        string? windowsDirOverride = null,
        IReadOnlyList<AppCacheTargetSpec>? targetsOverride = null)
    {
        _localAppDataOverride = localAppDataOverride;
        _roamingAppDataOverride = roamingAppDataOverride;
        _programDataOverride = programDataOverride;
        _windowsDirOverride = windowsDirOverride;
        _targetsOverride = targetsOverride;
    }

    internal List<AppCacheTarget> PreviewCaches()
    {
        var specs = DiscoverTargets();
        var results = new List<AppCacheTarget>(specs.Count);

        foreach (var spec in specs)
        {
            if (!IsSafeAppCachePath(spec.Path))
                continue;

            if (!Directory.Exists(spec.Path))
                continue;

            var (count, size) = MeasureDirectory(spec.Path);
            results.Add(new AppCacheTarget(spec.Id, spec.AppName, spec.Category, spec.Path, count, size)
            {
                Exists = true
            });
        }

        return results
            .OrderByDescending(t => t.SizeBytes)
            .ThenBy(t => t.AppName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    internal AppCacheCleanResult CleanTargets(
        IEnumerable<string> targetIds,
        bool protectGameShaderCaches = false,
        IReadOnlyList<string>? excludedEntries = null)
    {
        ArgumentNullException.ThrowIfNull(targetIds);
        var selected = new HashSet<string>(targetIds.Where(id => !string.IsNullOrWhiteSpace(id)), StringComparer.OrdinalIgnoreCase);
        if (selected.Count == 0)
            return new(0, 0, 0, []);

        long freedBytes = 0;
        var deletedFiles = 0;
        var skippedLocked = 0;
        var cleanedIds = new List<string>();

        foreach (var spec in DiscoverTargets())
        {
            if (!selected.Contains(spec.Id))
                continue;

            if (CacheExclusionPolicy.IsExcluded(spec.Id, spec.AppName, spec.Category, spec.Path, protectGameShaderCaches, excludedEntries))
                continue;

            if (!IsSafeAppCachePath(spec.Path) || !Directory.Exists(spec.Path))
                continue;

            var (freed, deleted, skipped) = CleanCacheDirectory(spec.Path);
            freedBytes += freed;
            deletedFiles += deleted;
            skippedLocked += skipped;
            cleanedIds.Add(spec.Id);
        }

        return new(freedBytes, deletedFiles, skippedLocked, cleanedIds);
    }

    internal static bool IsSafeAppCachePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;

        string norm;
        try
        {
            norm = Path.GetFullPath(path.Trim()).Replace('/', '\\').TrimEnd('\\');
        }
        catch
        {
            return false;
        }

        if (norm.Length <= 3)
            return false;

        foreach (var forbidden in ForbiddenSegments)
        {
            if (norm.Contains("\\" + forbidden, StringComparison.OrdinalIgnoreCase))
                return false;
        }

        var leaf = Path.GetFileName(norm);
        if (!AllowedCacheLeafNames.Contains(leaf))
            return false;

        // If leaf is generic "cache" (e.g. pip\cache or DeliveryOptimization\Cache), verify parent context.
        if (leaf.Equals("cache", StringComparison.OrdinalIgnoreCase))
        {
            var parent = Path.GetFileName(Path.GetDirectoryName(norm) ?? string.Empty);
            var isKnownContext =
                parent.Equals("pip", StringComparison.OrdinalIgnoreCase) ||
                parent.Equals("DeliveryOptimization", StringComparison.OrdinalIgnoreCase) ||
                parent.Equals("discord", StringComparison.OrdinalIgnoreCase) ||
                parent.Equals("Code", StringComparison.OrdinalIgnoreCase) ||
                parent.Equals("Default", StringComparison.OrdinalIgnoreCase) ||
                parent.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase) ||
                norm.Contains(@"\User Data\", StringComparison.OrdinalIgnoreCase);

            return isKnownContext;
        }

        return true;
    }

    internal IReadOnlyList<AppCacheTargetSpec> DiscoverTargets()
    {
        if (_targetsOverride is not null)
            return _targetsOverride;

        var localApp = _localAppDataOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roamingApp = _roamingAppDataOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var programData = _programDataOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var winDir = _windowsDirOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        var targets = new List<AppCacheTargetSpec>();

        // Browsers (Chromium User Data profiles: ONLY Cache, Code Cache, GPUCache)
        if (!string.IsNullOrWhiteSpace(localApp))
        {
            AddChromiumTargets(targets, "chrome", "Google Chrome", Path.Combine(localApp, "Google", "Chrome", "User Data"));
            AddChromiumTargets(targets, "edge", "Microsoft Edge", Path.Combine(localApp, "Microsoft", "Edge", "User Data"));
            AddChromiumTargets(targets, "brave", "Brave Browser", Path.Combine(localApp, "BraveSoftware", "Brave-Browser", "User Data"));
            AddFirefoxTargets(targets, Path.Combine(localApp, "Mozilla", "Firefox", "Profiles"));

            // Developer package caches
            targets.Add(new("npm-cache-local", "npm", "Developer Cache", Path.Combine(localApp, "npm-cache")));
            targets.Add(new("nuget-http-cache", "NuGet", "Developer Cache", Path.Combine(localApp, "NuGet", "http-cache")));
            targets.Add(new("nuget-v3-cache", "NuGet", "Developer Cache", Path.Combine(localApp, "NuGet", "v3-cache")));
            targets.Add(new("pip-cache", "pip", "Developer Cache", Path.Combine(localApp, "pip", "cache")));
        }

        if (!string.IsNullOrWhiteSpace(roamingApp))
        {
            // Discord
            var discordRoot = Path.Combine(roamingApp, "discord");
            targets.Add(new("discord-cache", "Discord", "App Cache", Path.Combine(discordRoot, "Cache")));
            targets.Add(new("discord-code-cache", "Discord", "App Cache", Path.Combine(discordRoot, "Code Cache")));
            targets.Add(new("discord-gpu-cache", "Discord", "App Cache", Path.Combine(discordRoot, "GPUCache")));

            // VS Code
            var vscodeRoot = Path.Combine(roamingApp, "Code");
            targets.Add(new("vscode-cache", "VS Code", "IDE Cache", Path.Combine(vscodeRoot, "Cache")));
            targets.Add(new("vscode-cached-data", "VS Code", "IDE Cache", Path.Combine(vscodeRoot, "CachedData")));
            targets.Add(new("vscode-gpu-cache", "VS Code", "IDE Cache", Path.Combine(vscodeRoot, "GPUCache")));

            // npm fallback in Roaming
            targets.Add(new("npm-cache-roaming", "npm", "Developer Cache", Path.Combine(roamingApp, "npm-cache")));
        }

        // Windows Delivery Optimization cache
        if (!string.IsNullOrWhiteSpace(winDir))
        {
            targets.Add(new(
                "win-delivery-opt-sw",
                "Windows Delivery Optimization",
                "Windows Cache",
                Path.Combine(winDir, "SoftwareDistribution", "DeliveryOptimization", "Cache")));
        }
        if (!string.IsNullOrWhiteSpace(programData))
        {
            targets.Add(new(
                "win-delivery-opt-pd",
                "Windows Delivery Optimization",
                "Windows Cache",
                Path.Combine(programData, "Microsoft", "Windows", "DeliveryOptimization", "Cache")));
        }

        return targets;
    }

    private static void AddChromiumTargets(List<AppCacheTargetSpec> targets, string prefix, string appName, string userDataDir)
    {
        if (!Directory.Exists(userDataDir))
            return;

        IEnumerable<string> profileDirs;
        try
        {
            profileDirs = Directory.EnumerateDirectories(userDataDir);
        }
        catch
        {
            return;
        }

        foreach (var profileDir in profileDirs)
        {
            var profileName = Path.GetFileName(profileDir);
            if (!profileName.Equals("Default", StringComparison.OrdinalIgnoreCase) &&
                !profileName.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var safeSlug = profileName.Replace(' ', '-').ToLowerInvariant();
            targets.Add(new($"{prefix}-{safeSlug}-cache", $"{appName} ({profileName})", "Browser Cache", Path.Combine(profileDir, "Cache")));
            targets.Add(new($"{prefix}-{safeSlug}-code-cache", $"{appName} ({profileName})", "Browser Code Cache", Path.Combine(profileDir, "Code Cache")));
            targets.Add(new($"{prefix}-{safeSlug}-gpu-cache", $"{appName} ({profileName})", "Browser GPU Cache", Path.Combine(profileDir, "GPUCache")));
        }
    }

    private static void AddFirefoxTargets(List<AppCacheTargetSpec> targets, string profilesDir)
    {
        if (!Directory.Exists(profilesDir))
            return;

        IEnumerable<string> profileDirs;
        try
        {
            profileDirs = Directory.EnumerateDirectories(profilesDir);
        }
        catch
        {
            return;
        }

        foreach (var profileDir in profileDirs)
        {
            var profileName = Path.GetFileName(profileDir);
            var safeSlug = profileName.Replace(' ', '-').ToLowerInvariant();
            targets.Add(new($"firefox-{safeSlug}-cache2", $"Mozilla Firefox ({profileName})", "Browser Cache", Path.Combine(profileDir, "cache2")));
        }
    }

    private static bool IsReparsePoint(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch
        {
            return true;
        }
    }

    private static (int Count, long SizeBytes) MeasureDirectory(string dir)
    {
        if (IsReparsePoint(dir))
            return (0, 0);

        long total = 0;
        var count = 0;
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
        return (count, total);
    }

    private static (long FreedBytes, int DeletedFiles, int SkippedLockedFiles) CleanCacheDirectory(string dir)
    {
        if (IsReparsePoint(dir))
            return (0, 0, 0);

        long freed = 0;
        var deleted = 0;
        var skipped = 0;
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
                    {
                        skipped++;
                        continue;
                    }
                    var len = fi.Length;
                    if (fi.IsReadOnly)
                        fi.IsReadOnly = false;
                    fi.Delete();
                    freed += len;
                    deleted++;
                }
                catch
                {
                    skipped++;
                }
            }

            foreach (var sub in Directory.EnumerateDirectories(dir, "*", opts).OrderByDescending(d => d.Length))
            {
                try
                {
                    var di = new DirectoryInfo(sub);
                    if ((di.Attributes & FileAttributes.ReparsePoint) != 0)
                        continue;
                    Directory.Delete(sub, recursive: false);
                }
                catch
                {
                    // Keep non-empty directory containing locked files.
                }
            }
        }
        catch
        {
            // Ignore enumeration failure.
        }

        return (freed, deleted, skipped);
    }
}
