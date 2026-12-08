using System.Diagnostics;
using System.IO;
using System.Text;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record UpdateRemnantTarget(
    string Id,
    string Name,
    string Path,
    long SizeBytes,
    int FileCount,
    bool IsSafeToClean);

internal sealed record UpdateRemnantCleanResult(
    long FreedBytes,
    int DeletedFiles,
    int SkippedLockedFiles,
    IReadOnlyList<string> CleanedTargetIds,
    IReadOnlyList<string> Errors);

internal sealed record HealthRepairStepResult(
    string StepName,
    string Command,
    bool Success,
    int ExitCode,
    string OutputSummary);

internal sealed record FullHealthRepairResult(
    bool Success,
    IReadOnlyList<HealthRepairStepResult> Steps,
    string SummaryMessage);

internal sealed class WindowsUpdateAndHealthRepairService
{
    private static readonly string[] AllowedRemnantSuffixes =
    [
        @"\Windows.old",
        @"\$WINDOWS.~BT",
        @"\$WINDOWS.~WS",
        @"\SoftwareDistribution\Download",
        @"\SoftwareDistribution\DeliveryOptimization",
        @"\Logs\CBS",
        @"\Windows\Temp"
    ];

    private readonly string? _systemDriveRootOverride;
    private readonly string? _windowsDirOverride;

    internal WindowsUpdateAndHealthRepairService(
        string? systemDriveRootOverride = null,
        string? windowsDirOverride = null)
    {
        _systemDriveRootOverride = systemDriveRootOverride;
        _windowsDirOverride = windowsDirOverride;
    }

    internal Task<IReadOnlyList<UpdateRemnantTarget>> ScanUpdateRemnantsAsync(
        CancellationToken cancellationToken = default)
    {
        return Task.Run<IReadOnlyList<UpdateRemnantTarget>>(() =>
        {
            var winDir = _windowsDirOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (string.IsNullOrWhiteSpace(winDir))
                winDir = @"C:\Windows";

            var sysDrive = _systemDriveRootOverride ?? Path.GetPathRoot(winDir);
            if (string.IsNullOrWhiteSpace(sysDrive))
                sysDrive = @"C:\";

            var specs = new (string Id, string Name, string Path, bool IsSafe)[]
            {
                ("win-old", "Previous Windows Installation (Windows.old)", Path.Combine(sysDrive, "Windows.old"), true),
                ("win-bt", "Windows Upgrade Temporary Files ($WINDOWS.~BT)", Path.Combine(sysDrive, "$WINDOWS.~BT"), true),
                ("win-ws", "Windows Setup Temporary Files ($WINDOWS.~WS)", Path.Combine(sysDrive, "$WINDOWS.~WS"), true),
                ("wu-download", "Windows Update Download Cache", Path.Combine(winDir, "SoftwareDistribution", "Download"), true),
                ("wu-delivery-opt", "Windows Delivery Optimization Cache", Path.Combine(winDir, "SoftwareDistribution", "DeliveryOptimization"), true),
                ("win-cbs-logs", "Windows CBS Component Logs", Path.Combine(winDir, "Logs", "CBS"), true),
                ("win-temp", "Windows System Temp", Path.Combine(winDir, "Temp"), true)
            };

            var results = new List<UpdateRemnantTarget>(specs.Length);
            foreach (var (id, name, path, isSafe) in specs)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!Directory.Exists(path))
                    continue;

                var (sizeBytes, fileCount) = MeasureDirectory(path, cancellationToken);
                results.Add(new UpdateRemnantTarget(id, name, path, sizeBytes, fileCount, isSafe));
            }

            return results
                .OrderByDescending(t => t.SizeBytes)
                .ThenBy(t => t.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }, cancellationToken);
    }

    internal Task<UpdateRemnantCleanResult> CleanUpdateRemnantsAsync(
        IEnumerable<UpdateRemnantTarget> targets,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(targets);
        var list = targets.ToList();

        return Task.Run(() =>
        {
            long totalFreed = 0;
            var totalDeleted = 0;
            var totalSkipped = 0;
            var cleanedIds = new List<string>();
            var errors = new List<string>();

            foreach (var target in list)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (!target.IsSafeToClean || !IsAllowedRemnantPath(target.Path))
                {
                    errors.Add($"Blocked unsafe remnant path: {target.Path}");
                    continue;
                }

                if (!Directory.Exists(target.Path))
                    continue;

                if (HasReparsePoint(target.Path))
                {
                    errors.Add($"Skipped reparse point: {target.Path}");
                    continue;
                }

                var removeRootIfEmpty = target.Id is "win-old" or "win-bt" or "win-ws";
                var (freed, deleted, skipped) = CleanDirectory(target.Path, removeRootIfEmpty, cancellationToken);
                totalFreed += freed;
                totalDeleted += deleted;
                totalSkipped += skipped;
                cleanedIds.Add(target.Id);
            }

            return new UpdateRemnantCleanResult(totalFreed, totalDeleted, totalSkipped, cleanedIds, errors);
        }, cancellationToken);
    }

    internal async Task<FullHealthRepairResult> RunFullHealthRepairAsync(
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
        {
            const string msg = "Windows Health Repair is supported on Windows only.";
            return new FullHealthRepairResult(false, [], msg);
        }

        var sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
        if (string.IsNullOrWhiteSpace(sys32))
            sys32 = @"C:\Windows\System32";

        var sysDriveRoot = Path.GetPathRoot(sys32) ?? @"C:\";
        var driveArg = sysDriveRoot.TrimEnd('\\');
        if (driveArg.Length == 0)
            driveArg = "C:";

        var dismExe = Path.Combine(sys32, "DISM.exe");
        var sfcExe = Path.Combine(sys32, "sfc.exe");
        var chkdskExe = Path.Combine(sys32, "chkdsk.exe");

        var pipeline = new (string StepName, string ExePath, string[] Args)[]
        {
            ("1/4 DISM Component Cleanup", dismExe, ["/Online", "/Cleanup-Image", "/StartComponentCleanup"]),
            ("2/4 DISM RestoreHealth", dismExe, ["/Online", "/Cleanup-Image", "/RestoreHealth"]),
            ("3/4 System File Checker (SFC)", sfcExe, ["/scannow"]),
            ("4/4 Check Disk Online Scan", chkdskExe, [driveArg, "/scan"])
        };

        var steps = new List<HealthRepairStepResult>(pipeline.Length);
        var allSucceeded = true;

        foreach (var (stepName, exePath, args) in pipeline)
        {
            ct.ThrowIfCancellationRequested();
            var cmdDisplay = $"{Path.GetFileName(exePath)} {string.Join(' ', args)}";
            progress?.Report($"=== {stepName}: {cmdDisplay} ===");

            var stepResult = await RunPinnedStepAsync(stepName, exePath, args, progress, ct).ConfigureAwait(false);
            steps.Add(stepResult);

            if (!stepResult.Success)
                allSucceeded = false;
        }

        var passedCount = steps.Count(s => s.Success);
        var summary = allSucceeded
            ? $"All {steps.Count} Windows health repair steps completed successfully."
            : $"Completed {passedCount}/{steps.Count} repair steps without errors; review step output for details.";

        return new FullHealthRepairResult(allSucceeded, steps, summary);
    }

    internal static bool IsAllowedRemnantPath(string? path)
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

        foreach (var suffix in AllowedRemnantSuffixes)
        {
            if (norm.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static async Task<HealthRepairStepResult> RunPinnedStepAsync(
        string stepName,
        string exePath,
        string[] args,
        IProgress<string>? progress,
        CancellationToken ct)
    {
        var cmdDisplay = $"{Path.GetFileName(exePath)} {string.Join(' ', args)}";
        if (!File.Exists(exePath))
        {
            var missing = $"Binary not found: {exePath}";
            progress?.Report(missing);
            return new HealthRepairStepResult(stepName, cmdDisplay, false, -1, missing);
        }

        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);

        using var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        try
        {
            if (!process.Start())
                return new HealthRepairStepResult(stepName, cmdDisplay, false, -1, $"Failed to start {Path.GetFileName(exePath)}.");
        }
        catch (Exception ex)
        {
            var err = $"Unable to launch {Path.GetFileName(exePath)}: {ex.Message}";
            progress?.Report(err);
            return new HealthRepairStepResult(stepName, cmdDisplay, false, -1, err);
        }

        using var reg = ct.Register(() =>
        {
            try
            {
                if (!process.HasExited)
                    process.Kill(entireProcessTree: true);
            }
            catch
            {
                // Ignore race when process already exited.
            }
        });

        var tail = new Queue<string>(8);
        var stdoutTask = PumpStreamAsync(process.StandardOutput, tail, progress, ct);
        var stderrTask = PumpStreamAsync(process.StandardError, tail, progress, ct);

        await Task.WhenAll(stdoutTask, stderrTask).ConfigureAwait(false);
        await process.WaitForExitAsync(ct).ConfigureAwait(false);

        string summary;
        lock (tail)
        {
            summary = tail.Count > 0 ? string.Join(" | ", tail) : $"Exit code {process.ExitCode}";
        }

        return new HealthRepairStepResult(stepName, cmdDisplay, process.ExitCode == 0, process.ExitCode, summary);
    }

    private static async Task PumpStreamAsync(
        StreamReader reader,
        Queue<string> tail,
        IProgress<string>? progress,
        CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            if (line is null) break;

            var cleaned = line.Replace("\0", string.Empty).Trim();
            if (cleaned.Length == 0) continue;

            progress?.Report(cleaned);
            lock (tail)
            {
                if (tail.Count >= 6)
                    tail.Dequeue();
                tail.Enqueue(cleaned);
            }
        }
    }

    private static (long SizeBytes, int FileCount) MeasureDirectory(string rootDir, CancellationToken ct)
    {
        long size = 0;
        var count = 0;
        var stack = new Stack<string>();
        stack.Push(rootDir);

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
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

                foreach (var file in di.EnumerateFiles())
                {
                    try
                    {
                        size += file.Length;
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

        return (size, count);
    }

    private static (long FreedBytes, int DeletedFiles, int SkippedLocked) CleanDirectory(
        string rootDir,
        bool removeRootIfEmpty,
        CancellationToken ct)
    {
        long freed = 0;
        var deleted = 0;
        var skipped = 0;

        var stack = new Stack<string>();
        var dirs = new List<string>();
        stack.Push(rootDir);

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var current = stack.Pop();
            if (HasReparsePoint(current))
                continue;

            if (removeRootIfEmpty || !current.Equals(rootDir, StringComparison.OrdinalIgnoreCase))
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

                    try
                    {
                        var len = file.Length;
                        if ((file.Attributes & FileAttributes.ReadOnly) != 0)
                            file.Attributes &= ~FileAttributes.ReadOnly;

                        file.Delete();
                        freed += len;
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
}
