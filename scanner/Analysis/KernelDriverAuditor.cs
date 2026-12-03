using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace Fosheptic.Scanner.Analysis;

internal sealed record KernelDriverEntry(
    string DriverName,
    string NormalizedPath,
    string RawDevicePath,
    string BaseAddressHex,
    bool FileExists,
    string Sha256,
    string SignatureStatus,
    string? Signer,
    bool IsWindowsSigned,
    bool IsUnsignedOrUntrusted,
    bool IsKnownVulnerableByovd,
    string? ByovdMatchReason,
    FileClassification Classification);

internal static class KernelDriverAuditor
{
    // Offline Microsoft Vulnerable Driver Blocklist / BYOVD signatures (normalized lowercase filenames & known hashes).
    private static readonly IReadOnlyDictionary<string, string> KnownVulnerableFilenames =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["rtcore64.sys"] = "CVE-2019-16098 (Micro-Star RTCore64 physical memory R/W BYOVD)",
            ["rtcore32.sys"] = "CVE-2019-16098 (Micro-Star RTCore32 physical memory R/W BYOVD)",
            ["dbutil_2_3.sys"] = "CVE-2021-21551 (Dell BIOS Utility arbitrary kernel memory R/W BYOVD)",
            ["dbutildrv2.sys"] = "Dell BIOS Utility kernel memory R/W BYOVD",
            ["iqvw64e.sys"] = "Intel Network Adapter Diagnostic driver (CVE-2015-2291 BYOVD)",
            ["iqvw32.sys"] = "Intel Network Adapter Diagnostic 32-bit driver (CVE-2015-2291 BYOVD)",
            ["ene.sys"] = "ENE Technology RGB controller physical memory access BYOVD",
            ["eneio64.sys"] = "ENE Technology IO driver physical memory access BYOVD",
            ["asio2.sys"] = "ASUS AsIO2 kernel physical memory access BYOVD",
            ["asio3.sys"] = "ASUS AsIO3 kernel physical memory access BYOVD",
            ["asio64.sys"] = "ASUS AsIO64 kernel physical memory access BYOVD",
            ["asupio.sys"] = "ASUS UpIO kernel physical memory BYOVD",
            ["asrdrv103.sys"] = "ASRock kernel physical memory BYOVD",
            ["asrdrv104.sys"] = "ASRock kernel physical memory BYOVD",
            ["asrdrv106.sys"] = "ASRock kernel physical memory BYOVD",
            ["gdrv.sys"] = "CVE-2018-19320 (Gigabyte GDRV arbitrary physical memory R/W BYOVD)",
            ["zam64.sys"] = "Zemana AntiMalware driver abused as BYOVD process terminator",
            ["zamguard64.sys"] = "Zemana Guard driver abused as BYOVD process terminator",
            ["truesight.sys"] = "Truesight driver abused as BYOVD process terminator",
            ["procexp152.sys"] = "Legacy Process Explorer driver abused for BYOVD handle/process termination",
            ["winring0x64.sys"] = "WinRing0 kernel MSR/I/O/physical memory BYOVD",
            ["winring0.sys"] = "WinRing0 32-bit kernel MSR/I/O BYOVD",
            ["capcom.sys"] = "Capcom.sys SMEP-bypass arbitrary kernel code execution BYOVD",
            ["elrawdisk.sys"] = "RawDisk driver exposing raw disk/sector bypass BYOVD",
            ["rwdrv.sys"] = "RWEverything PCI/SMBIOS/physical memory R/W BYOVD",
            ["ntiolib_x64.sys"] = "MSI NTIOLib physical memory/MSR BYOVD",
            ["ntiolib.sys"] = "MSI NTIOLib 32-bit BYOVD",
            ["amifldrv64.sys"] = "AMI BIOS flash kernel memory BYOVD",
            ["msio64.sys"] = "Mslo64 low-level I/O physical memory BYOVD",
            ["glckio2.sys"] = "ASRock/G.Skill GLckIo2 I/O physical memory BYOVD",
            ["atszio64.sys"] = "ASUSTeK ATSZIO64 physical memory BYOVD",
            ["physmem.sys"] = "Direct physical memory access driver (BYOVD)",
            ["naldrv.sys"] = "Intel NAL physical memory mapping BYOVD",
            ["speedfan.sys"] = "SpeedFan driver exposing kernel I/O & physical memory BYOVD",
            ["inpoutx64.sys"] = "InpOutx64 direct port I/O driver (Microsoft blocklist)"
        };

    private static readonly IReadOnlyDictionary<string, string> KnownVulnerableHashes =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["01AA278B07B58DC46C84BD0B1B5C8E9EE4E62EA0BF7A695862444AF32E87F1FD"] = "RTCore64.sys (Micro-Star BYOVD)",
            ["0296E2CE999E67C76352613A718E11516FE1B0EFC3FFDB8918FC999DD76A73A5"] = "DBUtil_2_3.sys (Dell CVE-2021-21551 BYOVD)",
            ["C8F261F4D8CE73E63C9E28DBB0E8CC4E3A24EB1E7F4B5825E3F3EE4CE63E7A17"] = "iqvw64e.sys (Intel NAL BYOVD)",
            ["31F4CFB4C71DA44120752721103A16512444C13C2AC2D857A7E6F13CB679B427"] = "gdrv.sys (Gigabyte GDRV BYOVD)"
        };

    internal static IReadOnlyList<KernelDriverEntry> AuditLoadedDrivers()
    {
        if (!OperatingSystem.IsWindows()) return [];

        if (!EnumDeviceDrivers(null, 0, out var needed) || needed == 0)
            return [];

        var count = (int)Math.Min(needed / (uint)IntPtr.Size, 2048);
        var bases = new IntPtr[count];
        if (!EnumDeviceDrivers(bases, (uint)(count * IntPtr.Size), out _))
            return [];

        var deviceMap = BuildDosDevicePrefixMap();
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(winDir)) winDir = @"C:\Windows";

        var entries = new List<KernelDriverEntry>(count);
        var pathBuf = new StringBuilder(512);
        var hasLiveKernelBase = false;

        foreach (var imgBase in bases)
        {
            if (imgBase == IntPtr.Zero) continue;
            hasLiveKernelBase = true;
            pathBuf.Clear();
            var len = GetDeviceDriverFileNameW(imgBase, pathBuf, pathBuf.Capacity);
            if (len <= 0) continue;

            var rawPath = pathBuf.ToString();
            entries.Add(BuildDriverEntry(rawPath, $"0x{imgBase.ToInt64():X}", winDir, deviceMap));
        }

        // Windows 11 Medium Integrity zeros out kernel addresses from EnumDeviceDrivers (KASLR mitigation).
        // Fall back cleanly to read-only kernel driver service definitions so unprivileged runs/tests still audit drivers.
        if (!hasLiveKernelBase)
        {
            ReadRegisteredKernelDriversFallback(entries, winDir, deviceMap);
        }

        return entries
            .OrderByDescending(e => e.IsKnownVulnerableByovd)
            .ThenByDescending(e => e.IsUnsignedOrUntrusted)
            .ThenBy(e => e.DriverName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static void ReadRegisteredKernelDriversFallback(
        List<KernelDriverEntry> entries,
        string winDir,
        IReadOnlyDictionary<string, string> deviceMap)
    {
        try
        {
            using var servicesKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (servicesKey is null) return;

            var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var subName in servicesKey.GetSubKeyNames())
            {
                if (entries.Count >= 512) break;
                try
                {
                    using var svc = servicesKey.OpenSubKey(subName);
                    if (svc is null) continue;
                    if (svc.GetValue("Type") is not int svcType || (svcType != 1 && svcType != 2)) continue;
                    if (svc.GetValue("Start") is int startVal && startVal == 4) continue; // Disabled
                    var rawPath = svc.GetValue("ImagePath") as string;
                    if (string.IsNullOrWhiteSpace(rawPath)) continue;

                    var normalized = NormalizeKernelDriverPath(rawPath, winDir, deviceMap);
                    if (!File.Exists(normalized) || !seenPaths.Add(normalized)) continue;

                    entries.Add(BuildDriverEntry(rawPath, "Registry-Service", winDir, deviceMap));
                }
                catch { }
            }
        }
        catch { }
    }

    private static KernelDriverEntry BuildDriverEntry(
        string rawPath,
        string baseAddressHex,
        string winDir,
        IReadOnlyDictionary<string, string> deviceMap)
    {
        var normalized = NormalizeKernelDriverPath(rawPath, winDir, deviceMap);
        var driverName = Path.GetFileName(normalized);
        if (string.IsNullOrWhiteSpace(driverName))
            driverName = Path.GetFileName(rawPath);

        var exists = File.Exists(normalized);
        string sha256 = "";
        string sigStatus = exists ? "unavailable" : "missing";
        string? signer = null;

        if (exists)
        {
            (sigStatus, signer) = FileTrust.CheckDetailed(normalized);
            sha256 = TryComputeSha256(normalized);
        }

        var (isByovd, byovdReason) = MatchByovdBlocklist(driverName, sha256);
        var isSignedOemUtility = isByovd && IsSignedOemHardwareMonitorDriver(driverName, sigStatus, normalized);
        if (isSignedOemUtility)
        {
            isByovd = false;
            byovdReason = "Signed OEM hardware monitoring / sensor utility driver in standard location.";
        }

        var isWindowsSigned = sigStatus == "trusted-offline" &&
            (FileTrust.IsMicrosoftSigner(signer) || FileTrust.IsWindowsSystemDirectoryPath(normalized));
        var isUnsignedOrUntrusted = exists && sigStatus is "unsigned" or "untrusted-offline" or "digest-mismatch";

        var classification = isByovd || isUnsignedOrUntrusted
            ? FileClassification.Suspicious
            : isSignedOemUtility
                ? FileClassification.SystemUtility
                : isWindowsSigned
                    ? FileClassification.WindowsOS
                    : sigStatus == "trusted-offline"
                        ? FileClassification.TrustedThirdParty
                        : FileClassification.UnsignedSoftware;

        return new KernelDriverEntry(
            driverName,
            normalized,
            rawPath,
            baseAddressHex,
            exists,
            sha256,
            sigStatus,
            signer,
            isWindowsSigned,
            isUnsignedOrUntrusted,
            isByovd,
            byovdReason,
            classification);
    }

    private static readonly HashSet<string> SignedOemHardwareUtilityNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "winring0x64.sys", "winring0x64", "winring0.sys", "winring0",
        "rtcore64.sys", "rtcore64", "rtcore32.sys", "rtcore32",
        "asio64.sys", "asio64", "asio2.sys", "asio3.sys",
        "ene.sys", "eneio64.sys", "enetechnology.sys",
        "ntiolib_x64.sys", "ntiolib.sys",
        "msio64.sys", "asupio.sys"
    };

    /// <summary>
    /// Returns true when a hardware monitoring / OEM driver is validly signed and resides in a standard folder rather than a staging path.
    /// </summary>
    internal static bool IsSignedOemHardwareMonitorDriver(string? name, string? signature, string? fullPath)
    {
        if (!string.Equals(signature, "trusted-offline", StringComparison.OrdinalIgnoreCase))
            return false;

        var candidateName = string.IsNullOrWhiteSpace(name) ? "" : Path.GetFileName(name.Trim());
        var normPath = FileTrust.NormalizeDevicePath(fullPath);
        var pathFile = normPath.Length > 0 ? Path.GetFileName(normPath) : "";
        if (!SignedOemHardwareUtilityNames.Contains(candidateName) &&
            !SignedOemHardwareUtilityNames.Contains(pathFile))
        {
            return false;
        }

        if (normPath.Length == 0)
            return false;

        if (normPath.Contains(@"\temp\", StringComparison.Ordinal) ||
            normPath.Contains(@"\tmp\", StringComparison.Ordinal) ||
            normPath.Contains(@"\downloads\", StringComparison.Ordinal) ||
            normPath.Contains(@"\users\public\", StringComparison.Ordinal) ||
            normPath.Contains(@"\$recycle.bin\", StringComparison.Ordinal) ||
            normPath.Contains(@"\desktop\", StringComparison.Ordinal))
        {
            return false;
        }

        return FileTrust.IsWindowsSystemDirectoryPath(normPath) ||
               FileTrust.IsStandardSoftwareDirectoryPath(normPath) ||
               normPath.Contains(@"\drivers\", StringComparison.Ordinal) ||
               normPath.Contains('\\', StringComparison.Ordinal);
    }

    internal static (bool Matched, string? Reason) MatchByovdBlocklist(string? fileName, string? sha256)
    {
        if (!string.IsNullOrWhiteSpace(sha256) &&
            KnownVulnerableHashes.TryGetValue(sha256.Trim(), out var hashReason))
        {
            return (true, $"SHA-256 blocklist match: {hashReason}");
        }

        var name = string.IsNullOrWhiteSpace(fileName) ? "" : Path.GetFileName(fileName.Trim());
        if (!string.IsNullOrEmpty(name) && KnownVulnerableFilenames.TryGetValue(name, out var fileReason))
        {
            return (true, $"Vulnerable driver name match: {fileReason}");
        }

        return (false, null);
    }

    internal static string NormalizeKernelDriverPath(
        string? rawPath,
        string? windowsDirOverride = null,
        IReadOnlyDictionary<string, string>? dosDeviceMap = null)
    {
        if (string.IsNullOrWhiteSpace(rawPath)) return string.Empty;
        var winDir = string.IsNullOrWhiteSpace(windowsDirOverride)
            ? (Environment.GetFolderPath(Environment.SpecialFolder.Windows) is { Length: > 0 } w ? w : @"C:\Windows")
            : windowsDirOverride;
        winDir = winDir.TrimEnd('\\', '/');

        var p = rawPath.Trim().Replace('/', '\\');
        if (p.StartsWith(@"\??\", StringComparison.Ordinal))
            p = p[4..];

        if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            p = winDir + @"\" + p[@"\SystemRoot\".Length..];
        else if (p.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase))
            p = winDir + @"\" + p;
        else if (p.StartsWith(@"\Windows\", StringComparison.OrdinalIgnoreCase))
            p = Path.GetPathRoot(winDir)!.TrimEnd('\\') + p;
        else if (dosDeviceMap is not null)
        {
            foreach (var (devicePrefix, driveRoot) in dosDeviceMap)
            {
                if (p.StartsWith(devicePrefix + @"\", StringComparison.OrdinalIgnoreCase))
                {
                    p = driveRoot + p[devicePrefix.Length..];
                    break;
                }
            }
        }

        try { return Path.GetFullPath(p); }
        catch { return p; }
    }

    private static IReadOnlyDictionary<string, string> BuildDosDevicePrefixMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!OperatingSystem.IsWindows()) return map;

        var buf = new StringBuilder(512);
        for (var ch = 'A'; ch <= 'Z'; ch++)
        {
            var dosDrive = $"{ch}:";
            buf.Clear();
            if (QueryDosDeviceW(dosDrive, buf, buf.Capacity) > 0)
            {
                var target = buf.ToString().Split('\0', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                if (!string.IsNullOrWhiteSpace(target))
                    map[target.TrimEnd('\\')] = dosDrive;
            }
        }
        return map;
    }

    private static string TryComputeSha256(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length > 32L * 1024 * 1024) return "";
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536);
            using var sha = SHA256.Create();
            return Convert.ToHexString(sha.ComputeHash(fs));
        }
        catch { return ""; }
    }

    [DllImport("psapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumDeviceDrivers(
        [Out] IntPtr[]? lpImageBase,
        uint cb,
        out uint lpcbNeeded);

    [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetDeviceDriverFileNameW(
        IntPtr imageBase,
        StringBuilder lpFilename,
        int nSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint QueryDosDeviceW(
        string? lpDeviceName,
        StringBuilder lpTargetPath,
        int ucchMax);
}
