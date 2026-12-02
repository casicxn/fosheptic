using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace Fosheptic.Scanner.Analysis;

internal sealed record NetworkConnectionEntry(
    string Protocol,
    string LocalAddress,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    string State,
    int Pid,
    string ProcessName,
    string ExecutablePath,
    FileClassification Classification,
    string ClassificationLabel,
    string SignatureStatus,
    string Publisher);

internal static class NetworkConnectionMapper
{
    private const int AfInet = 2;
    private const int TcpTableOwnerPidAll = 5;
    private const int UdpTableOwnerPid = 1;
    private const uint ErrorInsufficientBuffer = 122;
    private const int MaxTableBufferBytes = 8 * 1024 * 1024;

    private sealed record ProcessTrustSnapshot(
        string Name,
        string ExecutablePath,
        FileClassification Classification,
        string ClassificationLabel,
        string SignatureStatus,
        string Publisher);

    internal static IReadOnlyList<NetworkConnectionEntry> GetLiveConnections()
    {
        if (!OperatingSystem.IsWindows()) return [];

        var procCache = new Dictionary<int, ProcessTrustSnapshot>();
        var trustCache = new Dictionary<string, (FileClassification Cls, string Sig, string Pub)>(StringComparer.OrdinalIgnoreCase);

        var list = new List<NetworkConnectionEntry>();
        ReadTcpTable(list, procCache, trustCache);
        ReadUdpTable(list, procCache, trustCache);

        return list
            .OrderBy(c => c.State == "ESTABLISHED" ? 0 : c.State == "LISTEN" ? 1 : c.Protocol == "TCP" ? 2 : 3)
            .ThenBy(c => c.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(c => c.LocalPort)
            .ToList();
    }

    internal static string MapTcpState(uint state) => state switch
    {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => $"STATE_{state}"
    };

    private static void ReadTcpTable(
        List<NetworkConnectionEntry> output,
        Dictionary<int, ProcessTrustSnapshot> procCache,
        Dictionary<string, (FileClassification Cls, string Sig, string Pub)> trustCache)
    {
        uint bufLen = 0;
        var res = GetExtendedTcpTable(IntPtr.Zero, ref bufLen, false, AfInet, TcpTableOwnerPidAll, 0);
        if (res != ErrorInsufficientBuffer && res != 0) return;
        if (bufLen < 4 || bufLen > MaxTableBufferBytes) return;

        var ptr = Marshal.AllocHGlobal((int)bufLen);
        try
        {
            res = GetExtendedTcpTable(ptr, ref bufLen, false, AfInet, TcpTableOwnerPidAll, 0);
            if (res == ErrorInsufficientBuffer && bufLen <= MaxTableBufferBytes)
            {
                Marshal.FreeHGlobal(ptr);
                ptr = Marshal.AllocHGlobal((int)bufLen);
                res = GetExtendedTcpTable(ptr, ref bufLen, false, AfInet, TcpTableOwnerPidAll, 0);
            }
            if (res != 0 || bufLen < 4) return;

            var count = Marshal.ReadInt32(ptr);
            var maxRows = Math.Min(Math.Max(0, count), (int)((bufLen - 4) / 24));
            for (var i = 0; i < maxRows; i++)
            {
                var rowPtr = IntPtr.Add(ptr, 4 + i * 24);
                var stateVal = unchecked((uint)Marshal.ReadInt32(rowPtr, 0));
                var localAddrRaw = unchecked((uint)Marshal.ReadInt32(rowPtr, 4));
                var localPortRaw = unchecked((uint)Marshal.ReadInt32(rowPtr, 8));
                var remoteAddrRaw = unchecked((uint)Marshal.ReadInt32(rowPtr, 12));
                var remotePortRaw = unchecked((uint)Marshal.ReadInt32(rowPtr, 16));
                var pid = Marshal.ReadInt32(rowPtr, 20);

                var state = MapTcpState(stateVal);
                var localAddr = FormatIpv4(localAddrRaw);
                var localPort = DecodePort(localPortRaw);
                var remoteAddr = stateVal == 2 || remoteAddrRaw == 0 ? "0.0.0.0" : FormatIpv4(remoteAddrRaw);
                var remotePort = stateVal == 2 || remoteAddrRaw == 0 ? 0 : DecodePort(remotePortRaw);

                var proc = ResolveProcess(pid, procCache, trustCache);
                output.Add(new NetworkConnectionEntry(
                    "TCP",
                    localAddr,
                    localPort,
                    remoteAddr,
                    remotePort,
                    state,
                    pid,
                    proc.Name,
                    proc.ExecutablePath,
                    proc.Classification,
                    proc.ClassificationLabel,
                    proc.SignatureStatus,
                    proc.Publisher));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }
    }

    private static void ReadUdpTable(
        List<NetworkConnectionEntry> output,
        Dictionary<int, ProcessTrustSnapshot> procCache,
        Dictionary<string, (FileClassification Cls, string Sig, string Pub)> trustCache)
    {
        uint bufLen = 0;
        var res = GetExtendedUdpTable(IntPtr.Zero, ref bufLen, false, AfInet, UdpTableOwnerPid, 0);
        if (res != ErrorInsufficientBuffer && res != 0) return;
        if (bufLen < 4 || bufLen > MaxTableBufferBytes) return;

        var ptr = Marshal.AllocHGlobal((int)bufLen);
        try
        {
            res = GetExtendedUdpTable(ptr, ref bufLen, false, AfInet, UdpTableOwnerPid, 0);
            if (res == ErrorInsufficientBuffer && bufLen <= MaxTableBufferBytes)
            {
                Marshal.FreeHGlobal(ptr);
                ptr = Marshal.AllocHGlobal((int)bufLen);
                res = GetExtendedUdpTable(ptr, ref bufLen, false, AfInet, UdpTableOwnerPid, 0);
            }
            if (res != 0 || bufLen < 4) return;

            var count = Marshal.ReadInt32(ptr);
            var maxRows = Math.Min(Math.Max(0, count), (int)((bufLen - 4) / 12));
            for (var i = 0; i < maxRows; i++)
            {
                var rowPtr = IntPtr.Add(ptr, 4 + i * 12);
                var localAddrRaw = unchecked((uint)Marshal.ReadInt32(rowPtr, 0));
                var localPortRaw = unchecked((uint)Marshal.ReadInt32(rowPtr, 4));
                var pid = Marshal.ReadInt32(rowPtr, 8);

                var proc = ResolveProcess(pid, procCache, trustCache);
                output.Add(new NetworkConnectionEntry(
                    "UDP",
                    FormatIpv4(localAddrRaw),
                    DecodePort(localPortRaw),
                    "*",
                    0,
                    "BOUND",
                    pid,
                    proc.Name,
                    proc.ExecutablePath,
                    proc.Classification,
                    proc.ClassificationLabel,
                    proc.SignatureStatus,
                    proc.Publisher));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }
    }

    private static ProcessTrustSnapshot ResolveProcess(
        int pid,
        Dictionary<int, ProcessTrustSnapshot> procCache,
        Dictionary<string, (FileClassification Cls, string Sig, string Pub)> trustCache)
    {
        if (procCache.TryGetValue(pid, out var cached)) return cached;

        if (pid <= 4)
        {
            var sys = new ProcessTrustSnapshot(
                pid == 0 ? "System Idle" : "System",
                "",
                FileClassification.WindowsOS,
                SmartTriage.ClassificationLabel(FileClassification.WindowsOS),
                "trusted-offline",
                "Microsoft Windows");
            procCache[pid] = sys;
            return sys;
        }

        var name = $"PID {pid}";
        var exePath = "";
        try
        {
            using var proc = Process.GetProcessById(pid);
            name = proc.ProcessName;
            try
            {
                exePath = proc.MainModule?.FileName ?? "";
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or UnauthorizedAccessException)
            {
                // Protected/system processes often deny MainModule inspection without elevation.
            }
        }
        catch (Exception ex) when (ex is ArgumentException or Win32Exception or InvalidOperationException)
        {
            // Process exited between table read and lookup.
        }

        FileClassification cls;
        string sig;
        string pub;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            cls = FileClassification.UnsignedSoftware;
            sig = "unavailable";
            pub = "Unknown (access restricted or exited)";
        }
        else if (trustCache.TryGetValue(exePath, out var existing))
        {
            (cls, sig, pub) = existing;
        }
        else
        {
            var (status, signer) = FileTrust.CheckDetailed(exePath);
            sig = status;
            if (status == "digest-mismatch")
            {
                cls = FileClassification.Suspicious;
                pub = signer ?? "Invalid Signature";
            }
            else if (status == "trusted-offline" &&
                     (FileTrust.IsMicrosoftSigner(signer) || FileTrust.IsWindowsSystemDirectoryPath(exePath)))
            {
                cls = FileClassification.WindowsOS;
                pub = signer ?? "Microsoft Corporation";
            }
            else if (status == "trusted-offline")
            {
                cls = FileClassification.TrustedThirdParty;
                pub = signer ?? "Trusted Publisher";
            }
            else
            {
                cls = FileClassification.UnsignedSoftware;
                pub = signer ?? "Unsigned";
            }
            trustCache[exePath] = (cls, sig, pub);
        }

        var snapshot = new ProcessTrustSnapshot(
            name,
            exePath,
            cls,
            SmartTriage.ClassificationLabel(cls),
            sig,
            pub);
        procCache[pid] = snapshot;
        return snapshot;
    }

    private static string FormatIpv4(uint rawAddr) =>
        new IPAddress(BitConverter.GetBytes(rawAddr)).ToString();

    private static int DecodePort(uint rawPort) =>
        (ushort)IPAddress.NetworkToHostOrder(unchecked((short)(rawPort & 0xFFFF)));

    [DllImport("iphlpapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref uint pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetExtendedUdpTable(
        IntPtr pUdpTable,
        ref uint pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);
}
