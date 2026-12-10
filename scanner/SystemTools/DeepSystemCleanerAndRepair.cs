using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Text.RegularExpressions;
using Fosheptic.Scanner.Analysis;

namespace Fosheptic.Scanner.SystemTools;

internal enum RepairCommandKind
{
    SfcScanNow,
    DismRestoreHealth,
    DismAnalyzeComponentStore,
    RebuildIconAndFontCache
}

internal sealed record DeepCleanTargetSpec(
    string Id,
    string Name,
    string Category,
    string Path,
    bool RequiresAdmin);

internal sealed record DeepCleanTarget(
    string Id,
    string Name,
    string Category,
    string Path,
    int FileCount,
    long SizeBytes,
    bool Exists,
    bool RequiresAdmin);

internal sealed record DeepCleanResult(
    long FreedBytes,
    int DeletedFiles,
    int SkippedLockedFiles,
    IReadOnlyList<string> CleanedTargetIds,
    IReadOnlyList<string> Errors);

internal sealed record RepairStreamLine(
    string Text,
    bool IsError,
    int? Percent);

internal sealed record RepairExecutionResult(
    RepairCommandKind Kind,
    bool Success,
    int ExitCode,
    string Summary,
    IReadOnlyList<string> OutputLines);

internal sealed record RestorePointInfo(
    uint SequenceNumber,
    string Description,
    string CreationTimeRaw,
    DateTimeOffset? CreationTime,
    uint RestorePointType,
    uint EventType);

internal sealed record RestorePointOperationResult(
    bool Success,
    string Message,
    uint? SequenceNumber = null);

internal sealed partial class DeepSystemCleanerAndRepair
{
    private static readonly string[] AllowedPathMarkers =
    [
        @"\NVIDIA\DXCache",
        @"\NVIDIA\GLCache",
        @"\NVIDIA Corporation\NV_Cache",
        @"\AMD\DxCache",
        @"\AMD\DxcCache",
        @"\AMD\GLCache",
        @"\AMD\VkCache",
        @"\Intel\ShaderCache",
        @"\D3DSCache",
        @"\SoftwareDistribution\Download",
        @"\DeliveryOptimization\Cache",
        @"\Windows\Minidump",
        @"\Minidump",
        @"\WER\ReportArchive",
        @"\WER\ReportQueue"
    ];

    private readonly string? _localAppDataOverride;
    private readonly string? _programDataOverride;
    private readonly string? _windowsDirOverride;
    private readonly string? _userProfileOverride;
    private readonly IReadOnlyList<DeepCleanTargetSpec>? _targetsOverride;

    internal DeepSystemCleanerAndRepair(
        string? localAppDataOverride = null,
        string? programDataOverride = null,
        string? windowsDirOverride = null,
        string? userProfileOverride = null,
        IReadOnlyList<DeepCleanTargetSpec>? targetsOverride = null)
    {
        _localAppDataOverride = localAppDataOverride;
        _programDataOverride = programDataOverride;
        _windowsDirOverride = windowsDirOverride;
        _userProfileOverride = userProfileOverride;
        _targetsOverride = targetsOverride;
    }

    internal IReadOnlyList<DeepCleanTargetSpec> DiscoverTargets()
    {
        if (_targetsOverride is not null)
            return _targetsOverride;

        var localApp = _localAppDataOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var programData = _programDataOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var winDir = _windowsDirOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var userProfile = _userProfileOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        var targets = new List<DeepCleanTargetSpec>();

        if (!string.IsNullOrWhiteSpace(localApp))
        {
            // NVIDIA Shader Caches
            targets.Add(new("gpu-nvidia-dxcache", "NVIDIA DirectX Shader Cache", "GPU Shader Cache", Path.Combine(localApp, "NVIDIA", "DXCache"), false));
            targets.Add(new("gpu-nvidia-glcache", "NVIDIA OpenGL Shader Cache", "GPU Shader Cache", Path.Combine(localApp, "NVIDIA", "GLCache"), false));
            targets.Add(new("gpu-nvidia-nvcache-local", "NVIDIA NV_Cache (Local)", "GPU Shader Cache", Path.Combine(localApp, "NVIDIA Corporation", "NV_Cache"), false));

            // AMD Shader Caches
            targets.Add(new("gpu-amd-dxcache", "AMD DirectX Shader Cache", "GPU Shader Cache", Path.Combine(localApp, "AMD", "DxCache"), false));
            targets.Add(new("gpu-amd-dxccache", "AMD DXC Shader Cache", "GPU Shader Cache", Path.Combine(localApp, "AMD", "DxcCache"), false));
            targets.Add(new("gpu-amd-glcache", "AMD OpenGL Shader Cache", "GPU Shader Cache", Path.Combine(localApp, "AMD", "GLCache"), false));
            targets.Add(new("gpu-amd-vkcache", "AMD Vulkan Shader Cache", "GPU Shader Cache", Path.Combine(localApp, "AMD", "VkCache"), false));

            // Intel & DirectX Shader Caches
            targets.Add(new("gpu-intel-shadercache", "Intel Shader Cache", "GPU Shader Cache", Path.Combine(localApp, "Intel", "ShaderCache"), false));
            targets.Add(new("gpu-directx-d3dscache", "DirectX D3DSCache", "GPU Shader Cache", Path.Combine(localApp, "D3DSCache"), false));

            // User WER reports
            targets.Add(new("wer-local-archive", "Windows Error Reporting (User Archive)", "Crash & Error Reports", Path.Combine(localApp, "Microsoft", "Windows", "WER", "ReportArchive"), false));
            targets.Add(new("wer-local-queue", "Windows Error Reporting (User Queue)", "Crash & Error Reports", Path.Combine(localApp, "Microsoft", "Windows", "WER", "ReportQueue"), false));
        }

        if (!string.IsNullOrWhiteSpace(userProfile))
        {
            targets.Add(new(
                "gpu-intel-locallow-shadercache",
                "Intel Shader Cache (LocalLow)",
                "GPU Shader Cache",
                Path.Combine(userProfile, "AppData", "LocalLow", "Intel", "ShaderCache"),
                false));
        }

        if (!string.IsNullOrWhiteSpace(programData))
        {
            targets.Add(new("gpu-nvidia-nvcache-pd", "NVIDIA NV_Cache (ProgramData)", "GPU Shader Cache", Path.Combine(programData, "NVIDIA Corporation", "NV_Cache"), true));
            targets.Add(new("win-delivery-opt-pd", "Delivery Optimization Cache (ProgramData)", "Delivery Optimization", Path.Combine(programData, "Microsoft", "Windows", "DeliveryOptimization", "Cache"), true));
            targets.Add(new("wer-pd-archive", "Windows Error Reporting (System Archive)", "Crash & Error Reports", Path.Combine(programData, "Microsoft", "Windows", "WER", "ReportArchive"), true));
            targets.Add(new("wer-pd-queue", "Windows Error Reporting (System Queue)", "Crash & Error Reports", Path.Combine(programData, "Microsoft", "Windows", "WER", "ReportQueue"), true));
        }

        if (!string.IsNullOrWhiteSpace(winDir))
        {
            targets.Add(new("win-update-download", "Windows Update Download Cache", "Windows Update", Path.Combine(winDir, "SoftwareDistribution", "Download"), true));
            targets.Add(new("win-delivery-opt-sw", "Delivery Optimization Cache (Windows)", "Delivery Optimization", Path.Combine(winDir, "SoftwareDistribution", "DeliveryOptimization", "Cache"), true));
            targets.Add(new("win-minidumps", "Windows Kernel Minidumps", "Crash & Error Reports", Path.Combine(winDir, "Minidump"), true));
        }

        return targets;
    }

    internal static bool IsSafeDeepCleanPath(string? path)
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

        if (norm.Length <= 3 || norm.EndsWith(':'))
            return false;

        if (FileTrust.IsWindowsSystemDirectoryPath(norm))
            return false;

        foreach (var marker in AllowedPathMarkers)
        {
            if (norm.EndsWith(marker, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    internal List<DeepCleanTarget> PreviewTargets(bool includeMissing = false)
    {
        var specs = DiscoverTargets();
        var results = new List<DeepCleanTarget>(specs.Count);

        foreach (var spec in specs)
        {
            if (!IsSafeDeepCleanPath(spec.Path))
                continue;

            var exists = Directory.Exists(spec.Path);
            if (!exists && !includeMissing)
                continue;

            var (count, size) = exists ? MeasureDirectory(spec.Path) : (0, 0L);
            results.Add(new DeepCleanTarget(
                spec.Id,
                spec.Name,
                spec.Category,
                spec.Path,
                count,
                size,
                exists,
                spec.RequiresAdmin));
        }

        return results
            .OrderByDescending(t => t.SizeBytes)
            .ThenBy(t => t.Category, StringComparer.OrdinalIgnoreCase)
            .ThenBy(t => t.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    internal DeepCleanResult CleanTargets(
        IEnumerable<string> targetIds,
        bool protectGameShaderCaches = false,
        IReadOnlyList<string>? excludedEntries = null)
    {
        ArgumentNullException.ThrowIfNull(targetIds);
        var selected = new HashSet<string>(targetIds.Where(id => !string.IsNullOrWhiteSpace(id)), StringComparer.OrdinalIgnoreCase);
        if (selected.Count == 0)
            return new DeepCleanResult(0, 0, 0, [], []);

        long freedBytes = 0;
        var deletedFiles = 0;
        var skippedLocked = 0;
        var cleanedIds = new List<string>();
        var errors = new List<string>();

        foreach (var spec in DiscoverTargets())
        {
            if (!selected.Contains(spec.Id))
                continue;

            if (CacheExclusionPolicy.IsExcluded(spec.Id, spec.Name, spec.Category, spec.Path, protectGameShaderCaches, excludedEntries))
                continue;

            if (!IsSafeDeepCleanPath(spec.Path) || !Directory.Exists(spec.Path))
                continue;

            if (HasReparsePoint(spec.Path))
            {
                errors.Add($"Skipped reparse point: {spec.Path}");
                continue;
            }

            var (freed, deleted, skipped) = CleanDirectoryContents(spec.Path);
            freedBytes += freed;
            deletedFiles += deleted;
            skippedLocked += skipped;
            cleanedIds.Add(spec.Id);
        }

        return new DeepCleanResult(freedBytes, deletedFiles, skippedLocked, cleanedIds, errors);
    }

    internal Task<RepairExecutionResult> RunRepairAsync(
        RepairCommandKind kind,
        IProgress<RepairStreamLine>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (kind == RepairCommandKind.RebuildIconAndFontCache)
            return Task.Run(() => RebuildIconAndFontCache(progress, cancellationToken), cancellationToken);

        var sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
        if (string.IsNullOrWhiteSpace(sys32))
            sys32 = @"C:\Windows\System32";

        var (fileName, arguments) = kind switch
        {
            RepairCommandKind.SfcScanNow => (Path.Combine(sys32, "sfc.exe"), "/scannow"),
            RepairCommandKind.DismRestoreHealth => (Path.Combine(sys32, "dism.exe"), "/Online /Cleanup-Image /RestoreHealth"),
            RepairCommandKind.DismAnalyzeComponentStore => (Path.Combine(sys32, "dism.exe"), "/Online /Cleanup-Image /AnalyzeComponentStore"),
            _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null)
        };

        return RunStreamingProcessAsync(kind, fileName, arguments, progress, cancellationToken);
    }

    private RepairExecutionResult RebuildIconAndFontCache(
        IProgress<RepairStreamLine>? progress,
        CancellationToken cancellationToken)
    {
        var output = new List<string>();
        var localApp = _localAppDataOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var winDir = _windowsDirOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        var deleted = 0;
        var skipped = 0;

        void Report(string msg, bool isErr = false, int? pct = null)
        {
            output.Add(msg);
            progress?.Report(new RepairStreamLine(msg, isErr, pct));
        }

        Report("Starting Icon & Font cache cleanup...", pct: 10);

        if (!string.IsNullOrWhiteSpace(localApp))
        {
            var iconCacheDb = Path.Combine(localApp, "IconCache.db");
            if (File.Exists(iconCacheDb))
            {
                if (TryDeleteFile(iconCacheDb)) deleted++; else skipped++;
            }

            var explorerDir = Path.Combine(localApp, "Microsoft", "Windows", "Explorer");
            if (Directory.Exists(explorerDir))
            {
                foreach (var pattern in new[] { "iconcache_*.db", "thumbcache_*.db" })
                {
                    if (cancellationToken.IsCancellationRequested) break;
                    try
                    {
                        foreach (var file in Directory.EnumerateFiles(explorerDir, pattern))
                        {
                            if (TryDeleteFile(file)) deleted++;
                            else skipped++;
                        }
                    }
                    catch
                    {
                        skipped++;
                    }
                }
            }
        }

        Report($"Icon/Thumbnail cache pass complete (removed: {deleted}, locked/in-use: {skipped}).", pct: 60);

        if (!string.IsNullOrWhiteSpace(winDir) && !cancellationToken.IsCancellationRequested)
        {
            var fontCache = Path.Combine(winDir, "System32", "FNTCACHE.DAT");
            if (File.Exists(fontCache))
            {
                if (TryDeleteFile(fontCache))
                {
                    deleted++;
                    Report("Removed FNTCACHE.DAT (rebuilds on next boot).");
                }
                else
                {
                    skipped++;
                    Report("FNTCACHE.DAT is locked by Windows (requires elevated/reboot clear).");
                }
            }
        }

        // Refresh shell icon cache without killing Explorer.
        if (OperatingSystem.IsWindows() && !cancellationToken.IsCancellationRequested)
        {
            try
            {
                var sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
                var ie4uinit = Path.Combine(string.IsNullOrWhiteSpace(sys32) ? @"C:\Windows\System32" : sys32, "ie4uinit.exe");
                if (File.Exists(ie4uinit))
                {
                    using var proc = Process.Start(new ProcessStartInfo
                    {
                        FileName = ie4uinit,
                        Arguments = "-show",
                        UseShellExecute = false,
                        CreateNoWindow = true
                    });
                    proc?.WaitForExit(3000);
                    Report("Triggered shell icon refresh via ie4uinit.exe -show.", pct: 100);
                }
            }
            catch (Exception ex)
            {
                Report($"Shell icon refresh warning: {ex.Message}", isErr: true, pct: 100);
            }
        }

        var summary = $"Icon & Font cache rebuild finished: {deleted} removed, {skipped} locked.";
        return new RepairExecutionResult(RepairCommandKind.RebuildIconAndFontCache, true, 0, summary, output);
    }

    private static async Task<RepairExecutionResult> RunStreamingProcessAsync(
        RepairCommandKind kind,
        string fileName,
        string arguments,
        IProgress<RepairStreamLine>? progress,
        CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
            return new RepairExecutionResult(kind, false, -1, "Supported on Windows only.", ["Supported on Windows only."]);

        var output = new List<string>();
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };

        using var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        try
        {
            if (!process.Start())
                return new RepairExecutionResult(kind, false, -1, $"Failed to start {Path.GetFileName(fileName)}.", output);
        }
        catch (Exception ex)
        {
            var msg = $"Unable to launch {Path.GetFileName(fileName)}: {ex.Message}";
            output.Add(msg);
            return new RepairExecutionResult(kind, false, -1, msg, output);
        }

        using var reg = cancellationToken.Register(() =>
        {
            try
            {
                if (!process.HasExited)
                    process.Kill(entireProcessTree: true);
            }
            catch
            {
                // Ignore kill race.
            }
        });

        var stdoutTask = ReadStreamAsync(process.StandardOutput, isError: false, output, progress, cancellationToken);
        var stderrTask = ReadStreamAsync(process.StandardError, isError: true, output, progress, cancellationToken);

        await Task.WhenAll(stdoutTask, stderrTask).ConfigureAwait(false);
        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);

        var ok = process.ExitCode == 0;
        var summary = ok
            ? $"{kind} completed successfully (exit code 0)."
            : $"{kind} exited with code {process.ExitCode}.";

        return new RepairExecutionResult(kind, ok, process.ExitCode, summary, output);
    }

    private static async Task ReadStreamAsync(
        StreamReader reader,
        bool isError,
        List<string> sink,
        IProgress<RepairStreamLine>? progress,
        CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            if (line is null) break;

            var cleaned = line.Replace("\0", string.Empty).Trim();
            if (cleaned.Length == 0) continue;

            int? pct = TryParsePercent(cleaned);
            lock (sink)
            {
                sink.Add(cleaned);
            }
            progress?.Report(new RepairStreamLine(cleaned, isError, pct));
        }
    }

    internal static int? TryParsePercent(string line)
    {
        var match = PercentRegex().Match(line);
        if (!match.Success) return null;
        if (double.TryParse(match.Groups[1].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var val))
        {
            return Math.Clamp((int)Math.Round(val), 0, 100);
        }
        return null;
    }

    internal static IReadOnlyList<RestorePointInfo> ListRestorePoints()
    {
        if (!OperatingSystem.IsWindows())
            return [];

        var list = new List<RestorePointInfo>();
        try
        {
            var scope = new ManagementScope(@"\\.\root\default");
            scope.Connect();
            using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT SequenceNumber, Description, CreationTime, RestorePointType, EventType FROM SystemRestore"));
            foreach (ManagementObject obj in searcher.Get())
            {
                var seq = Convert.ToUInt32(obj["SequenceNumber"] ?? 0u, CultureInfo.InvariantCulture);
                var desc = obj["Description"]?.ToString() ?? string.Empty;
                var rawTime = obj["CreationTime"]?.ToString() ?? string.Empty;
                var rpType = Convert.ToUInt32(obj["RestorePointType"] ?? 0u, CultureInfo.InvariantCulture);
                var evType = Convert.ToUInt32(obj["EventType"] ?? 0u, CultureInfo.InvariantCulture);

                DateTimeOffset? parsed = null;
                if (rawTime.Length >= 14)
                {
                    try
                    {
                        parsed = new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(rawTime));
                    }
                    catch
                    {
                        // Ignore malformed WMI timestamp.
                    }
                }

                list.Add(new RestorePointInfo(seq, desc, rawTime, parsed, rpType, evType));
            }
        }
        catch
        {
            return [];
        }

        return list.OrderByDescending(r => r.SequenceNumber).ToList();
    }

    internal static RestorePointOperationResult CreateRestorePoint(
        string description,
        uint restorePointType = 12, // MODIFY_SETTINGS
        uint eventType = 100)       // BEGIN_SYSTEM_CHANGE
    {
        if (!OperatingSystem.IsWindows())
            return new RestorePointOperationResult(false, "Windows System Restore is supported on Windows only.");

        if (string.IsNullOrWhiteSpace(description))
            return new RestorePointOperationResult(false, "Restore point description is required.");

        try
        {
            var scope = new ManagementScope(@"\\.\root\default");
            scope.Connect();

            using var systemRestoreClass = new ManagementClass(scope, new ManagementPath("SystemRestore"), null);
            using var inParams = systemRestoreClass.GetMethodParameters("CreateRestorePoint");
            inParams["Description"] = description.Trim();
            inParams["RestorePointType"] = restorePointType;
            inParams["EventType"] = eventType;

            using var outParams = systemRestoreClass.InvokeMethod("CreateRestorePoint", inParams, null);
            var returnVal = Convert.ToUInt32(outParams?["ReturnValue"] ?? 1u, CultureInfo.InvariantCulture);

            if (returnVal == 0)
            {
                var latest = ListRestorePoints().FirstOrDefault();
                return new RestorePointOperationResult(true, "Restore point created successfully.", latest?.SequenceNumber);
            }

            return new RestorePointOperationResult(false, $"CreateRestorePoint failed with WMI return code {returnVal}.");
        }
        catch (UnauthorizedAccessException)
        {
            return new RestorePointOperationResult(false, "Administrator privileges are required to create a Windows Restore Point.");
        }
        catch (ManagementException mex)
        {
            return new RestorePointOperationResult(false, $"System Restore WMI error: {mex.Message}");
        }
        catch (Exception ex)
        {
            return new RestorePointOperationResult(false, $"Failed to create restore point: {ex.Message}");
        }
    }

    private static (int FileCount, long SizeBytes) MeasureDirectory(string dirPath)
    {
        var count = 0;
        long total = 0;
        var stack = new Stack<string>();
        stack.Push(dirPath);

        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (HasReparsePoint(current))
                continue;

            try
            {
                var di = new DirectoryInfo(current);
                foreach (var sub in di.GetDirectories())
                {
                    if ((sub.Attributes & FileAttributes.ReparsePoint) == 0)
                        stack.Push(sub.FullName);
                }

                foreach (var f in di.EnumerateFiles())
                {
                    try
                    {
                        total += f.Length;
                        count++;
                    }
                    catch
                    {
                        // Ignore inaccessible file metadata.
                    }
                }
            }
            catch
            {
                // Ignore inaccessible subdirectories.
            }
        }

        return (count, total);
    }

    private static (long FreedBytes, int DeletedFiles, int SkippedLockedFiles) CleanDirectoryContents(string rootDir)
    {
        long freed = 0;
        var deleted = 0;
        var skipped = 0;

        var stack = new Stack<string>();
        var dirs = new List<string>();
        stack.Push(rootDir);

        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (HasReparsePoint(current))
                continue;

            if (!current.Equals(rootDir, StringComparison.OrdinalIgnoreCase))
                dirs.Add(current);

            try
            {
                var di = new DirectoryInfo(current);
                foreach (var sub in di.GetDirectories())
                {
                    if ((sub.Attributes & FileAttributes.ReparsePoint) == 0)
                        stack.Push(sub.FullName);
                }

                foreach (var file in di.EnumerateFiles())
                {
                    if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        skipped++;
                        continue;
                    }

                    long size = 0;
                    try
                    {
                        size = file.Length;
                        if ((file.Attributes & FileAttributes.ReadOnly) != 0)
                            file.Attributes &= ~FileAttributes.ReadOnly;

                        file.Delete();
                        freed += size;
                        deleted++;
                    }
                    catch
                    {
                        skipped++;
                    }
                }
            }
            catch
            {
                skipped++;
            }
        }

        for (var i = dirs.Count - 1; i >= 0; i--)
        {
            try
            {
                if (Directory.Exists(dirs[i]) && !Directory.EnumerateFileSystemEntries(dirs[i]).Any())
                    Directory.Delete(dirs[i], recursive: false);
            }
            catch
            {
                // Keep non-empty or locked folders.
            }
        }

        return (freed, deleted, skipped);
    }

    private static bool TryDeleteFile(string path)
    {
        try
        {
            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
                return false;
            if ((attrs & FileAttributes.ReadOnly) != 0)
                File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
            File.Delete(path);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool HasReparsePoint(string path)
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

    [GeneratedRegex(@"(\d{1,3}(?:\.\d+)?)\s*%", RegexOptions.CultureInvariant)]
    private static partial Regex PercentRegex();
}
