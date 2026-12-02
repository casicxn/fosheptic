using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Fosheptic.Scanner.Analysis;

internal sealed record MemoryAnomalyEntry(
    int Pid,
    string ProcessName,
    string ExecutablePath,
    string AddressHex,
    long RegionSizeBytes,
    string Protection,
    string AnomalyKind,
    string Summary,
    FileClassification ProcessClassification);

internal static class MemoryAnomalyScanner
{
    private const uint ProcessQueryInformation = 0x0400;
    private const uint ProcessVmRead = 0x0010;
    private const uint MemCommit = 0x1000;
    private const uint MemPrivate = 0x20000;
    private const uint PageExecuteRead = 0x20;
    private const uint PageExecuteReadWrite = 0x40;
    private const uint PageExecuteWriteCopy = 0x80;
    private const long MaxUserAddress = 0x7FFFFFFEFFFFL;

    private static readonly HashSet<string> KnownJitHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "msedge", "msedgewebview2", "firefox", "brave", "opera", "vivaldi",
        "code", "devenv", "electron", "discord", "discordcanary", "discordptb",
        "steam", "steamwebhelper", "spotify", "node", "dotnet", "java", "javaw",
        "pwsh", "powershell", "fosheptic",
        "nvidia", "nvidia overlay", "nvidia share", "nvcontainer", "nvidia web helper",
        "radeon", "radeonsoftware", "amdrsserv", "obs64", "obs32", "overwolf",
        "epicgameslauncher", "riotclientservices", "battle.net",
        "rider64", "clion64", "idea64", "pycharm64", "webstorm64"
    };

    /// <summary>Returns true for browsers, runtimes, IDEs, launchers, and overlays that routinely allocate JIT RWX pages.</summary>
    internal static bool IsKnownJitOrRuntimeHost(string? processName, string? exePath = null)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        var norm = processName.Trim();
        if (norm.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            norm = norm[..^4];

        if (!KnownJitHosts.Contains(norm))
            return false;

        if (!string.IsNullOrWhiteSpace(exePath) && FileTrust.IsHighRiskStagingPath(exePath))
        {
            var (status, _) = FileTrust.CheckDetailed(exePath);
            if (status != "trusted-offline")
                return false;
        }

        return true;
    }

    internal static bool ShouldFlagPrivateRwxRegion(FileClassification processClassification, string? processName, string? exePath = null)
    {
        if (processClassification is FileClassification.WindowsOS or FileClassification.TrustedThirdParty)
            return false;
        return !IsKnownJitOrRuntimeHost(processName, exePath);
    }

    internal static IReadOnlyList<MemoryAnomalyEntry> ScanRunningProcesses(
        TimeSpan? timeBudget = null,
        int maxProcesses = 40,
        int maxFindings = 40)
    {
        if (!OperatingSystem.IsWindows()) return [];

        var deadline = Environment.TickCount64 + (long)(timeBudget ?? TimeSpan.FromMilliseconds(1500)).TotalMilliseconds;
        var results = new List<MemoryAnomalyEntry>();
        var processes = Process.GetProcesses();
        var inspected = 0;

        try
        {
            foreach (var proc in processes)
            {
                if (Environment.TickCount64 > deadline || results.Count >= maxFindings || inspected >= maxProcesses)
                    break;

                if (proc.Id <= 4 || proc.Id == Environment.ProcessId)
                    continue;

                string procName;
                try { procName = proc.ProcessName; }
                catch (InvalidOperationException) { continue; }

                string exePath = "";
                try { exePath = proc.MainModule?.FileName ?? ""; }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or UnauthorizedAccessException)
                {
                    continue;
                }

                // Skip protected Windows OS directories to avoid noisy/access-denied checks on system daemons.
                if (FileTrust.IsWindowsSystemDirectoryPath(exePath))
                    continue;

                inspected++;
                var isJitHost = IsKnownJitOrRuntimeHost(procName, exePath);
                var procCls = ClassifyProcessPath(exePath);
                ScanSingleProcess(proc.Id, procName, exePath, procCls, isJitHost, deadline, maxFindings, results);
            }
        }
        finally
        {
            foreach (var p in processes)
                p.Dispose();
        }

        return results;
    }

    internal static IReadOnlyList<MemoryAnomalyEntry> ScanProcessById(int pid, int maxFindings = 16)
    {
        if (!OperatingSystem.IsWindows() || pid <= 4) return [];
        try
        {
            using var proc = Process.GetProcessById(pid);
            var name = proc.ProcessName;
            string exePath = "";
            try { exePath = proc.MainModule?.FileName ?? ""; } catch { }
            var results = new List<MemoryAnomalyEntry>();
            var procCls = ClassifyProcessPath(exePath);
            ScanSingleProcess(pid, name, exePath, procCls, IsKnownJitOrRuntimeHost(name, exePath),
                Environment.TickCount64 + 1000, maxFindings, results);
            return results;
        }
        catch (Exception ex) when (ex is ArgumentException or Win32Exception or InvalidOperationException)
        {
            return [];
        }
    }

    internal static bool HasPeHeaderBytes(ReadOnlySpan<byte> headerBytes)
    {
        if (headerBytes.Length < 0x80) return false;
        if (headerBytes[0] != 0x4D || headerBytes[1] != 0x5A) return false;
        var eLfanew = BinaryPrimitives.ReadInt32LittleEndian(headerBytes.Slice(0x3C, 4));
        if (eLfanew < 0x40 || eLfanew > headerBytes.Length - 4) return false;
        return headerBytes[eLfanew] == 0x50 && headerBytes[eLfanew + 1] == 0x45 &&
               headerBytes[eLfanew + 2] == 0x00 && headerBytes[eLfanew + 3] == 0x00;
    }

    private static void ScanSingleProcess(
        int pid,
        string procName,
        string exePath,
        FileClassification procCls,
        bool isJitHost,
        long deadlineTick,
        int maxFindings,
        List<MemoryAnomalyEntry> results)
    {
        var hProc = OpenProcess(ProcessQueryInformation | ProcessVmRead, false, (uint)pid);
        if (hProc == IntPtr.Zero) return;

        try
        {
            long address = 0x10000L;
            var mbiSize = (UIntPtr)Marshal.SizeOf<MemoryBasicInformation>();
            var headerBuf = new byte[4096];

            for (var iter = 0; iter < 12000 && address < MaxUserAddress && results.Count < maxFindings; iter++)
            {
                if ((iter & 63) == 0 && Environment.TickCount64 > deadlineTick)
                    break;

                if (VirtualQueryEx(hProc, (IntPtr)address, out var mbi, mbiSize) == UIntPtr.Zero)
                    break;

                var regionSize = (long)mbi.RegionSize;
                if (regionSize <= 0 || address + regionSize <= address)
                    break;

                var isPrivateExec = mbi.State == MemCommit &&
                                    mbi.Type == MemPrivate &&
                                    mbi.Protect is PageExecuteRead or PageExecuteReadWrite or PageExecuteWriteCopy &&
                                    regionSize is >= 16384 and <= 64L * 1024 * 1024;

                if (isPrivateExec)
                {
                    var prot = mbi.Protect == PageExecuteReadWrite ? "RWX"
                        : mbi.Protect == PageExecuteRead ? "RX" : "WCX";
                    var hasPe = ReadProcessMemory(hProc, mbi.BaseAddress, headerBuf, headerBuf.Length, out var bytesRead) &&
                                (int)bytesRead >= 0x80 &&
                                HasPeHeaderBytes(headerBuf.AsSpan(0, (int)bytesRead));

                    if (hasPe)
                    {
                        results.Add(new MemoryAnomalyEntry(
                            pid,
                            procName,
                            exePath,
                            $"0x{mbi.BaseAddress.ToInt64():X}",
                            regionSize,
                            prot,
                            "unbacked-pe-header",
                            $"Unbacked private {prot} region contains an embedded PE/MZ header ({regionSize / 1024} KB).",
                            procCls));
                    }
                    else if (mbi.Protect == PageExecuteReadWrite &&
                             regionSize >= 65536 &&
                             !isJitHost &&
                             ShouldFlagPrivateRwxRegion(procCls, procName, exePath))
                    {
                        results.Add(new MemoryAnomalyEntry(
                            pid,
                            procName,
                            exePath,
                            $"0x{mbi.BaseAddress.ToInt64():X}",
                            regionSize,
                            prot,
                            "private-rwx-region",
                            $"Large private RWX executable region ({regionSize / 1024} KB) in non-JIT process.",
                            procCls));
                    }
                }

                address += regionSize;
            }
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            // Ignore transient termination errors.
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    private static FileClassification ClassifyProcessPath(string exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return FileClassification.UnsignedSoftware;
        var (status, signer) = FileTrust.CheckDetailed(exePath);
        if (status == "digest-mismatch") return FileClassification.Suspicious;
        if (status == "trusted-offline")
            return FileTrust.IsMicrosoftSigner(signer) || FileTrust.IsWindowsSystemDirectoryPath(exePath)
                ? FileClassification.WindowsOS
                : FileClassification.TrustedThirdParty;
        return FileClassification.UnsignedSoftware;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryBasicInformation
    {
        internal IntPtr BaseAddress;
        internal IntPtr AllocationBase;
        internal uint AllocationProtect;
        internal ushort PartitionId;
        internal UIntPtr RegionSize;
        internal uint State;
        internal uint Protect;
        internal uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern UIntPtr VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out MemoryBasicInformation lpBuffer, UIntPtr dwLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, [Out] byte[] lpBuffer, int dwSize, out UIntPtr lpNumberOfBytesRead);
}
