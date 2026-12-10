using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record LockingProcessEntry(
    int Pid,
    string ProcessName,
    string AppType,
    bool IsProtectedSystemProcess);

internal sealed record ProcessTerminateResult(
    bool Success,
    int Pid,
    string Message);

internal sealed record WingetUpgradeEntry(
    string Name,
    string Id,
    string CurrentVersion,
    string AvailableVersion,
    string Source);

internal sealed record WingetUpgradeResult(
    bool Success,
    string AppId,
    int ExitCode,
    string Message);

internal sealed class FileUnlockerAndWingetService
{
    private const int RmRebootReasonNone = 0;
    private const int ErrorMoreData = 234;
    private const int CchRmMaxAppName = 255;
    private const int CchRmMaxSvcName = 63;

    private static readonly HashSet<string> ProtectedProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "System",
        "Idle",
        "csrss",
        "lsass",
        "wininit",
        "services",
        "smss",
        "svchost",
        "explorer",
        "winlogon"
    };

    internal static bool IsProtectedSystemProcessName(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
            return true;

        var trimmed = processName.Trim();
        if (trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            trimmed = trimmed[..^4];

        return ProtectedProcessNames.Contains(trimmed);
    }

    internal IReadOnlyList<LockingProcessEntry> FindLockingProcesses(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !OperatingSystem.IsWindows())
            return [];

        var fullPath = Path.GetFullPath(filePath.Trim());
        if (!File.Exists(fullPath))
            return [];

        var sessionKey = Guid.NewGuid().ToString("N");
        var res = RmStartSession(out var handle, 0, sessionKey);
        if (res != 0)
            return [];

        try
        {
            var resources = new[] { fullPath };
            res = RmRegisterResources(handle, (uint)resources.Length, resources, 0, null, 0, null);
            if (res != 0)
                return [];

            uint pnProcInfoNeeded = 0;
            uint pnProcInfo = 0;
            uint lpdwRebootReasons = RmRebootReasonNone;

            res = RmGetList(handle, out pnProcInfoNeeded, ref pnProcInfo, null, out lpdwRebootReasons);
            if (res != ErrorMoreData || pnProcInfoNeeded == 0)
                return [];

            var processInfo = new RM_PROCESS_INFO[pnProcInfoNeeded];
            pnProcInfo = pnProcInfoNeeded;

            res = RmGetList(handle, out pnProcInfoNeeded, ref pnProcInfo, processInfo, out lpdwRebootReasons);
            if (res != 0)
                return [];

            var results = new List<LockingProcessEntry>((int)pnProcInfo);
            var seenPids = new HashSet<int>();

            for (var i = 0; i < pnProcInfo; i++)
            {
                var info = processInfo[i];
                var pid = info.Process.dwProcessId;
                if (pid <= 0 || !seenPids.Add(pid))
                    continue;

                var name = info.strAppName?.Trim();
                if (string.IsNullOrWhiteSpace(name))
                {
                    try
                    {
                        using var p = Process.GetProcessById(pid);
                        name = p.ProcessName;
                    }
                    catch
                    {
                        name = $"PID {pid}";
                    }
                }

                // Also check actual ProcessName when available so protected system processes are never misclassified.
                var actualProcName = name;
                try
                {
                    using var p = Process.GetProcessById(pid);
                    actualProcName = p.ProcessName;
                }
                catch
                {
                    // Process may have exited or access denied.
                }

                var isProtected = IsProtectedSystemProcessName(actualProcName) || IsProtectedSystemProcessName(name);
                var appType = info.ApplicationType.ToString();
                results.Add(new LockingProcessEntry(pid, name, appType, isProtected));
            }

            return results;
        }
        finally
        {
            _ = RmEndSession(handle);
        }
    }

    internal ProcessTerminateResult TerminateLockingProcess(int pid)
    {
        if (!OperatingSystem.IsWindows())
            return new ProcessTerminateResult(false, pid, "Supported on Windows only.");

        if (pid <= 4)
            return new ProcessTerminateResult(false, pid, $"ProtectedSystem guard: Process PID {pid} cannot be terminated.");

        try
        {
            using var proc = Process.GetProcessById(pid);
            var procName = proc.ProcessName;
            if (IsProtectedSystemProcessName(procName))
            {
                return new ProcessTerminateResult(
                    false,
                    pid,
                    $"ProtectedSystem guard: Critical OS process '{procName}' (PID {pid}) cannot be terminated.");
            }

            proc.Kill(entireProcessTree: false);
            proc.WaitForExit(3000);
            return new ProcessTerminateResult(true, pid, $"Terminated locking process '{procName}' (PID {pid}).");
        }
        catch (ArgumentException)
        {
            return new ProcessTerminateResult(false, pid, $"Process PID {pid} is no longer running.");
        }
        catch (Exception ex)
        {
            return new ProcessTerminateResult(false, pid, $"Failed to terminate PID {pid}: {ex.Message}");
        }
    }

    internal async Task<IReadOnlyList<WingetUpgradeEntry>> CheckOutdatedAppsAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return [];

        var (exitCode, stdout, _) = await RunWingetAsync(
            ["upgrade", "--accept-source-agreements", "--disable-interactivity"],
            cancellationToken).ConfigureAwait(false);

        if (string.IsNullOrWhiteSpace(stdout))
            return [];

        // winget returns 0 on success; even with non-zero source warnings stdout can contain the table.
        _ = exitCode;
        return ParseWingetUpgradeOutput(stdout);
    }

    internal async Task<WingetUpgradeResult> UpgradeAppAsync(string appId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(appId))
            return new WingetUpgradeResult(false, string.Empty, -1, "App ID is required.");

        if (!OperatingSystem.IsWindows())
            return new WingetUpgradeResult(false, appId, -1, "Winget is supported on Windows only.");

        var trimmedId = appId.Trim();
        var (exitCode, stdout, stderr) = await RunWingetAsync(
            ["upgrade", "--id", trimmedId, "--silent", "--accept-package-agreements", "--accept-source-agreements"],
            cancellationToken).ConfigureAwait(false);

        if (exitCode == 0)
            return new WingetUpgradeResult(true, trimmedId, 0, $"Upgraded '{trimmedId}' successfully.");

        var detail = !string.IsNullOrWhiteSpace(stderr) ? stderr.Trim() : stdout.Trim();
        return new WingetUpgradeResult(
            false,
            trimmedId,
            exitCode,
            string.IsNullOrWhiteSpace(detail)
                ? $"winget exited with code {exitCode}."
                : detail);
    }

    internal static IReadOnlyList<WingetUpgradeEntry> ParseWingetUpgradeOutput(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
            return [];

        var lines = output
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace('\r', '\n')
            .Split('\n');

        var headerIdx = -1;
        var idCol = -1;
        var verCol = -1;
        var availCol = -1;
        var srcCol = -1;

        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            var idxId = line.IndexOf("Id", StringComparison.Ordinal);
            var idxVer = line.IndexOf("Version", StringComparison.Ordinal);
            var idxAvail = line.IndexOf("Available", StringComparison.Ordinal);
            if (line.Contains("Name", StringComparison.Ordinal) &&
                idxId > 0 && idxVer > idxId && idxAvail > idxVer)
            {
                headerIdx = i;
                idCol = idxId;
                verCol = idxVer;
                availCol = idxAvail;
                srcCol = line.IndexOf("Source", StringComparison.Ordinal);
                break;
            }
        }

        if (headerIdx < 0)
            return [];

        var results = new List<WingetUpgradeEntry>();
        var startIdx = headerIdx + 1;

        // Skip separator line (---)
        if (startIdx < lines.Length && lines[startIdx].TrimStart().StartsWith("---", StringComparison.Ordinal))
            startIdx++;

        for (var i = startIdx; i < lines.Length; i++)
        {
            var line = lines[i];
            if (string.IsNullOrWhiteSpace(line))
                continue;

            var trimmed = line.Trim();
            if (trimmed.StartsWith("---", StringComparison.Ordinal) ||
                trimmed.Contains("upgrades available", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains("explicit targeting", StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            if (line.Length <= availCol)
                continue;

            var name = SafeSlice(line, 0, idCol).Trim();
            var id = SafeSlice(line, idCol, verCol).Trim();
            var current = SafeSlice(line, verCol, availCol).Trim();
            var available = srcCol > availCol
                ? SafeSlice(line, availCol, srcCol).Trim()
                : line[availCol..].Trim();
            var source = srcCol > availCol && line.Length > srcCol
                ? line[srcCol..].Trim()
                : string.Empty;

            if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(id) || string.IsNullOrWhiteSpace(available))
                continue;

            results.Add(new WingetUpgradeEntry(name, id, current, available, source));
        }

        return results;
    }

    private static string SafeSlice(string line, int start, int end)
    {
        if (start >= line.Length)
            return string.Empty;
        var clampedEnd = Math.Min(end, line.Length);
        return clampedEnd > start ? line[start..clampedEnd] : string.Empty;
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunWingetAsync(
        string[] args,
        CancellationToken cancellationToken)
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var wingetPath = string.IsNullOrWhiteSpace(localAppData)
            ? string.Empty
            : Path.Combine(localAppData, "Microsoft", "WindowsApps", "winget.exe");

        if (string.IsNullOrWhiteSpace(wingetPath) || !File.Exists(wingetPath))
            return (-1, string.Empty, "winget.exe not found in WindowsApps.");

        var psi = new ProcessStartInfo
        {
            FileName = wingetPath,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);

        try
        {
            using var proc = Process.Start(psi);
            if (proc is null)
                return (-1, string.Empty, "Unable to launch winget.exe.");

            var stdoutTask = proc.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderrTask = proc.StandardError.ReadToEndAsync(cancellationToken);
            await Task.WhenAll(stdoutTask, stderrTask).ConfigureAwait(false);
            await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);

            return (proc.ExitCode, await stdoutTask.ConfigureAwait(false), await stderrTask.ConfigureAwait(false));
        }
        catch (Exception ex)
        {
            return (-1, string.Empty, ex.Message);
        }
    }

    private enum RM_APP_TYPE
    {
        RmUnknownApp = 0,
        RmMainWindow = 1,
        RmOtherWindow = 2,
        RmService = 3,
        RmExplorer = 4,
        RmConsole = 5,
        RmCritical = 1000
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CchRmMaxAppName + 1)]
        public string strAppName;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CchRmMaxSvcName + 1)]
        public string strServiceShortName;

        public RM_APP_TYPE ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;

        [MarshalAs(UnmanagedType.Bool)]
        public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RmStartSession(
        out uint pSessionHandle,
        int dwSessionFlags,
        string strSessionKey);

    [DllImport("rstrtmgr.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RmEndSession(uint pSessionHandle);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RmRegisterResources(
        uint pSessionHandle,
        uint nFiles,
        string[] rgsFileNames,
        uint nApplications,
        [In] RM_UNIQUE_PROCESS[]? rgApplications,
        uint nServices,
        string[]? rgsServiceNames);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RmGetList(
        uint dwSessionHandle,
        out uint pnProcInfoNeeded,
        ref uint pnProcInfo,
        [In, Out] RM_PROCESS_INFO[]? rgAffectedApps,
        out uint lpdwRebootReasons);
}
