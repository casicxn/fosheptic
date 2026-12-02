using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace Fosheptic.Scanner.Analysis;

internal sealed record ProcessNode(
    int Pid,
    int ParentPid,
    string Name,
    string ExecutablePath,
    FileClassification Classification,
    string ClassificationLabel,
    IReadOnlyList<ProcessNode> Children);

internal sealed record FileLockingProcess(
    int Pid,
    string AppName,
    string ServiceShortName,
    string AppType,
    string ExecutablePath,
    bool IsRestartable);

internal static class ProcessTreeAndLockAnalyzer
{
    private const uint Th32csSnapProcess = 0x00000002;
    private const uint ErrorMoreData = 234;

    internal static IReadOnlyList<ProcessNode> BuildProcessTree()
    {
        if (!OperatingSystem.IsWindows()) return [];

        var snapshot = CreateToolhelp32Snapshot(Th32csSnapProcess, 0);
        if (snapshot == IntPtr.Zero || snapshot == new IntPtr(-1))
            return [];

        var rawEntries = new List<(int Pid, int ParentPid, string Name, string ExecutablePath)>();
        var trustCache = new Dictionary<string, FileClassification>(StringComparer.OrdinalIgnoreCase);

        try
        {
            var entry = new ProcessEntry32W { dwSize = (uint)Marshal.SizeOf<ProcessEntry32W>() };
            if (Process32FirstW(snapshot, ref entry))
            {
                do
                {
                    var pid = unchecked((int)entry.th32ProcessID);
                    var ppid = unchecked((int)entry.th32ParentProcessID);
                    var name = string.IsNullOrWhiteSpace(entry.szExeFile) ? $"PID {pid}" : entry.szExeFile.Trim();
                    var exePath = TryGetProcessExecutablePath(pid);
                    rawEntries.Add((pid, ppid, name, exePath));
                }
                while (Process32NextW(snapshot, ref entry));
            }
        }
        finally
        {
            CloseHandle(snapshot);
        }

        return BuildTreeFromFlatList(rawEntries, path => ClassifyExecutableCached(path, trustCache));
    }

    internal static IReadOnlyList<ProcessNode> BuildTreeFromFlatList(
        IReadOnlyList<(int Pid, int ParentPid, string Name, string ExecutablePath)> entries,
        Func<string, FileClassification>? classifier = null)
    {
        if (entries is null || entries.Count == 0) return [];

        var classify = classifier ?? (p =>
            FileTrust.IsWindowsSystemDirectoryPath(p) ? FileClassification.WindowsOS : FileClassification.UnsignedSoftware);

        var byPid = new Dictionary<int, (int Pid, int ParentPid, string Name, string ExecutablePath)>();
        foreach (var item in entries)
            byPid.TryAdd(item.Pid, item);

        var childrenByParent = new Dictionary<int, List<int>>();
        var roots = new List<int>();

        foreach (var item in byPid.Values)
        {
            var hasValidParent = item.ParentPid != item.Pid &&
                                 item.ParentPid > 0 &&
                                 byPid.ContainsKey(item.ParentPid) &&
                                 !CreatesCycle(item.Pid, item.ParentPid, byPid);
            if (hasValidParent)
            {
                if (!childrenByParent.TryGetValue(item.ParentPid, out var list))
                {
                    list = [];
                    childrenByParent[item.ParentPid] = list;
                }
                list.Add(item.Pid);
            }
            else
            {
                roots.Add(item.Pid);
            }
        }

        var built = new HashSet<int>();
        ProcessNode BuildNode(int pid)
        {
            var info = byPid[pid];
            var cls = classify(info.ExecutablePath);
            var childNodes = new List<ProcessNode>();
            if (built.Add(pid) && childrenByParent.TryGetValue(pid, out var childPids))
            {
                foreach (var childPid in childPids.OrderBy(p => byPid[p].Name, StringComparer.OrdinalIgnoreCase).ThenBy(p => p))
                {
                    if (!built.Contains(childPid))
                        childNodes.Add(BuildNode(childPid));
                }
            }
            return new ProcessNode(
                info.Pid,
                info.ParentPid,
                info.Name,
                info.ExecutablePath,
                cls,
                SmartTriage.ClassificationLabel(cls),
                childNodes);
        }

        return roots
            .OrderBy(pid => byPid[pid].Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(pid => pid)
            .Select(BuildNode)
            .ToList();
    }

    internal static IReadOnlyList<FileLockingProcess> FindLockingProcesses(string filePath)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(filePath))
            return [];

        string fullPath;
        try { fullPath = Path.GetFullPath(filePath); }
        catch { return []; }

        if (!File.Exists(fullPath)) return [];

        var sessionKey = new StringBuilder(64);
        if (RmStartSession(out var sessionHandle, 0, sessionKey) != 0)
            return [];

        try
        {
            var resources = new[] { fullPath };
            if (RmRegisterResources(sessionHandle, 1, resources, 0, IntPtr.Zero, 0, null) != 0)
                return [];

            uint needed = 0;
            uint count = 0;
            uint rebootReasons = 0;

            var status = RmGetList(sessionHandle, out needed, ref count, null, ref rebootReasons);
            if (status == 0 || needed == 0)
                return [];
            if (status != ErrorMoreData)
                return [];

            count = Math.Min(needed, 256);
            var infos = new RmProcessInfo[count];
            status = RmGetList(sessionHandle, out needed, ref count, infos, ref rebootReasons);
            if (status != 0 && status != ErrorMoreData)
                return [];

            var results = new List<FileLockingProcess>((int)count);
            for (var i = 0; i < (int)Math.Min(count, (uint)infos.Length); i++)
            {
                var info = infos[i];
                var pid = info.Process.dwProcessId;
                var exePath = TryGetProcessExecutablePath(pid);
                results.Add(new FileLockingProcess(
                    pid,
                    info.strAppName?.Trim() ?? "",
                    info.strServiceShortName?.Trim() ?? "",
                    MapRmAppType(info.ApplicationType),
                    exePath,
                    info.bRestartable));
            }
            return results;
        }
        finally
        {
            _ = RmEndSession(sessionHandle);
        }
    }

    private static bool CreatesCycle(int nodePid, int parentPid, Dictionary<int, (int Pid, int ParentPid, string Name, string ExecutablePath)> byPid)
    {
        var cur = parentPid;
        for (var hop = 0; hop < 64; hop++)
        {
            if (cur == nodePid) return true;
            if (!byPid.TryGetValue(cur, out var p) || p.ParentPid <= 0 || p.ParentPid == cur) return false;
            cur = p.ParentPid;
        }
        return true;
    }

    private static FileClassification ClassifyExecutableCached(string exePath, Dictionary<string, FileClassification> cache)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return FileClassification.UnsignedSoftware;
        if (cache.TryGetValue(exePath, out var existing)) return existing;

        var (status, signer) = FileTrust.CheckDetailed(exePath);
        var cls = status == "digest-mismatch"
            ? FileClassification.Suspicious
            : status == "trusted-offline"
                ? (FileTrust.IsMicrosoftSigner(signer) || FileTrust.IsWindowsSystemDirectoryPath(exePath)
                    ? FileClassification.WindowsOS
                    : FileClassification.TrustedThirdParty)
                : FileTrust.IsWindowsSystemDirectoryPath(exePath)
                    ? FileClassification.WindowsOS
                    : FileClassification.UnsignedSoftware;

        cache[exePath] = cls;
        return cls;
    }

    private static string TryGetProcessExecutablePath(int pid)
    {
        if (pid <= 4) return "";
        try
        {
            using var proc = Process.GetProcessById(pid);
            return proc.MainModule?.FileName ?? "";
        }
        catch (Exception ex) when (ex is ArgumentException or Win32Exception or InvalidOperationException or UnauthorizedAccessException)
        {
            return "";
        }
    }

    private static string MapRmAppType(uint appType) => appType switch
    {
        1 => "MainWindow",
        2 => "OtherWindow",
        3 => "Service",
        4 => "Explorer",
        5 => "Console",
        1000 => "Critical",
        _ => "Unknown"
    };

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry32W
    {
        internal uint dwSize;
        internal uint cntUsage;
        internal uint th32ProcessID;
        internal IntPtr th32DefaultHeapID;
        internal uint th32ModuleID;
        internal uint cntThreads;
        internal uint th32ParentProcessID;
        internal int pcPriClassBase;
        internal uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        internal string szExeFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RmUniqueProcess
    {
        internal int dwProcessId;
        internal System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RmProcessInfo
    {
        internal RmUniqueProcess Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        internal string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        internal string strServiceShortName;
        internal uint ApplicationType;
        internal uint AppStatus;
        internal uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)]
        internal bool bRestartable;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref ProcessEntry32W lppe);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref ProcessEntry32W lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, StringBuilder strSessionKey);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RmRegisterResources(
        uint dwSessionHandle,
        uint nFiles,
        string[] rgsFileNames,
        uint nApplications,
        IntPtr rgApplications,
        uint nServices,
        string[]? rgsServiceNames);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RmGetList(
        uint dwSessionHandle,
        out uint pnProcInfoNeeded,
        ref uint pnProcInfo,
        [In, Out] RmProcessInfo[]? rgAffectedApps,
        ref uint lpdwRebootReasons);

    [DllImport("rstrtmgr.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RmEndSession(uint dwSessionHandle);
}
