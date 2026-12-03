using System.Text.RegularExpressions;

namespace Fosheptic.Scanner.Analysis;

internal sealed record IntelSignature(
    string Id,
    string Name,
    string Category,
    string CategoryLabel,
    string Severity,
    bool SystemDll,
    string[] Aliases,
    string[] Extensions,
    string[] Collectors,
    string Description,
    string DetectionMethod,
    string VerifySteps);

internal sealed record DualUseToolEntry(
    string Id,
    string Name,
    string Subcategory,
    string Severity,
    bool ContextualArchive,
    string[] Aliases,
    string WhySuspicious,
    string LegitUse,
    string RecommendedAction);

internal sealed record ManualGuideStep(
    string Id,
    string Title,
    string Description);

internal sealed record VerificationCommands(
    string? ExplorerCommand,
    string? PowerShellCommand,
    string? UsnQueryCommand,
    bool IsDevicePath);

internal static partial class ForensicIntelDb
{
    internal static IReadOnlyDictionary<string, string> CategoryLabels { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["injector-memory"] = "Memory Injectors & Kernel Mappers",
        ["proxy-dll"] = "Proxy DLLs & Sideloading",
        ["byovd-driver"] = "Vulnerable Kernel Drivers (BYOVD)",
        ["network-spoof"] = "Identity Spoofers & Traffic Tools",
        ["anti-forensic"] = "Trace Cleaners & Log Tampering",
        ["debugger-sniffer"] = "Debuggers, Dumpers & Analyzers",
        ["macro-automation"] = "Input Automation & HID Bridges"
    };

    internal static string CategoryLabel(string category) =>
        CategoryLabels.TryGetValue(category, out var label) ? label : category;

    internal static IReadOnlyDictionary<string, string> DualUseToolIdAliases { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["ida-pro"] = "ida",
        ["charles-proxy"] = "charles"
    };

    private static readonly IReadOnlyDictionary<string, (string Method, string Verify)> DefaultMethods =
        new Dictionary<string, (string Method, string Verify)>(StringComparer.OrdinalIgnoreCase)
        {
            ["injector-memory"] = (
                "Correlated across Amcache, ShimCache, BAM/DAM, Prefetch (.pf), loaded modules, and USN records.",
                "Verify the binary path, digital signature, and execution timestamp."),
            ["proxy-dll"] = (
                "Detected via user-space executable scan, loaded process modules, and Authenticode digest checks.",
                "Confirm whether the DLL resides outside Windows System32 and check its publisher signature."),
            ["byovd-driver"] = (
                "Detected via Windows Services registry audit, Event 7045, Amcache, and USN .sys file activity.",
                "Verify whether the driver belongs to installed hardware monitoring software or an unsigned loader."),
            ["network-spoof"] = (
                "Detected via Amcache, BAM/DAM, kernel driver inventory, and PowerShell/DNS telemetry.",
                "Inspect the executable location, timestamp, and associated network/hardware changes."),
            ["anti-forensic"] = (
                "Detected via cleanup tool Prefetch entries, PowerShell Event 4104, Event Log 1102/104, and USN deletion trails.",
                "Review timestamps to distinguish scheduled maintenance from abrupt telemetry clearing."),
            ["debugger-sniffer"] = (
                "Detected via Amcache, ShimCache, BAM/DAM, and UserAssist execution traces.",
                "Confirm whether this diagnostic or reverse-engineering tool belongs to an authorized developer workflow."),
            ["macro-automation"] = (
                "Detected via Amcache, BAM/DAM, Autoruns, USB HID device descriptors, and script artifacts.",
                "Inspect the referenced script/profile path and attached USB device class.")
        };

    private static IntelSignature Sig(
        string id, string name, string category, string severity,
        string[] aliases, string[] extensions, string[] collectors, string description,
        bool systemDll = false, string? method = null, string? verify = null)
    {
        var fallback = DefaultMethods.TryGetValue(category, out var def)
            ? def
            : ("Correlated across Windows execution history and file metadata collectors.", "Verify file path, digital signature, and timestamp.");
        return new(
            id, name, category, CategoryLabel(category), severity, systemDll,
            aliases, extensions, collectors, description,
            method ?? fallback.Item1,
            verify ?? fallback.Item2);
    }

    internal static IReadOnlyList<IntelSignature> AllSignatures { get; } =
    [
        // 1. Memory Injectors, Loaders & Process Tampering
        Sig("xenos", "Xenos Injector", "injector-memory", "critical", ["xenos","xenos.exe","xenos64.exe"], [".exe",".pf"], ["amcache-history","shimcache-history","windows-prefetch","windows-bam-dam"], "DLL injection utility supporting manual-map and kernel-mode injection."),
        Sig("extreme-injector", "Extreme Injector", "injector-memory", "critical", ["extremeinjector","extreme injector","extreme_injector.exe"], [".exe",".pf"], ["amcache-history","shimcache-history","windows-prefetch","download-history"], "Process DLL injector supporting stealth and manual-map injection."),
        Sig("manualmap", "ManualMap / KDMapper", "injector-memory", "critical", ["manualmap","manual_map","mmap_injector","kdmapper","kdmapper.exe"], [".exe",".sys",".pf"], ["amcache-history","shimcache-history","windows-bam-dam"], "Mapper utility capable of loading unsigned kernel drivers or unbacked PE modules into memory."),
        Sig("drvmap", "DrvMap / Kernel Driver Mapper", "injector-memory", "critical", ["drvmap","drvmap.exe","drvmap_x64.exe","kernelmapper"], [".exe",".sys",".pf"], ["amcache-history","shimcache-history","windows-bam-dam","windows-usn"], "Kernel mapper bypassing driver signature enforcement via vulnerable signed drivers."),
        Sig("sinmapper", "SinMapper / KDU / DSEFix", "injector-memory", "critical", ["sinmapper","sinmapper.exe","kdu.exe","kdu_x64.exe","dsefix.exe"], [".exe",".sys",".pf"], ["amcache-history","shimcache-history","windows-bam-dam","windows-prefetch"], "Kernel driver mapper utilities designed to bypass Windows Driver Signature Enforcement (DSE)."),
        Sig("blackbone", "BlackBone / Thread Hijack Injector", "injector-memory", "critical", ["blackbone","blackbonedrv10.sys","threadhijack","alpc_injector","syscall_injector"], [".exe",".sys",".dll"], ["amcache-history","shimcache-history","windows-bam-dam","windows-autoruns"], "Kernel or syscall-based memory injection framework."),
        Sig("gh-injector", "GH Injector", "injector-memory", "critical", ["ghinjector","gh_injector.exe","gh injector"], [".exe",".dll",".pf"], ["amcache-history","shimcache-history","windows-bam-dam"], "Multi-method native DLL injector utility."),
        Sig("face-injector", "Face Injector", "injector-memory", "critical", ["faceinjector","face_injector.exe","face-injector"], [".exe",".pf"], ["amcache-history","shimcache-history","windows-bam-dam"], "Open-source stealth DLL injection utility."),
        Sig("winject", "Winject", "injector-memory", "high", ["winject","winject.exe"], [".exe",".pf"], ["amcache-history","shimcache-history","windows-prefetch"], "Classic Windows process DLL injector."),
        Sig("saz-injector", "SazInjector", "injector-memory", "high", ["sazinjector","saz_injector.exe"], [".exe",".pf"], ["amcache-history","download-history","windows-prefetch"], "Lightweight DLL injection utility."),
        Sig("eulen-loader", "Eulen Memory Loader", "injector-memory", "critical", ["eulen","eulen.exe","eulen_loader","eulencheats"], [".exe",".dll",".pf"], ["amcache-history","shimcache-history","windows-prefetch","windows-bam-dam"], "Known unverified memory loader/injector leaving artifacts in Amcache, ShimCache, BAM, and Prefetch."),
        Sig("redengine-loader", "redENGINE Loader", "injector-memory", "critical", ["redengine","redengine.exe","re_loader","red_engine"], [".exe",".dll",".pf"], ["amcache-history","shimcache-history","windows-prefetch","download-history"], "Known script executor & injector often staged in temporary/download folders."),
        Sig("skript-client", "Skript External Overlay", "injector-memory", "critical", ["skript","skript.gg","skript.exe","skript_loader"], [".exe",".pf"], ["amcache-history","shimcache-history","windows-bam-dam","windows-usn"], "External overlay and memory client typically staged from Temp or removable drives."),
        Sig("keyauth-loader", "KeyAuth / Protected Loader Artifact", "injector-memory", "high", ["keyauth","keyauth.win","keyauth.cc","keyauth_","loader_keyauth","authgg","skcrypt"], [".exe",".dll",".json",".log"], ["download-history","amcache-history","windows-usn","powershell-metadata"], "Licensing/obfuscation artifact frequently bundled with unverified third-party loaders."),
        Sig("processhacker", "Process Hacker", "injector-memory", "medium", ["processhacker","processhacker.exe","kprocesshacker.sys"], [".exe",".sys",".pf"], ["amcache-history","shimcache-history","windows-prefetch","windows-bam-dam"], "Advanced process/memory monitor supporting DLL injection and kernel-level inspection."),
        Sig("systeminformer", "System Informer", "injector-memory", "low", ["systeminformer","systeminformer.exe","ksysteminformer.sys"], [".exe",".sys",".pf"], ["amcache-history","shimcache-history","windows-prefetch"], "Modern open-source task manager successor to Process Hacker with deep module/memory views."),
        Sig("cheatengine", "Cheat Engine", "injector-memory", "medium", ["cheatengine","cheatengine.exe","cheatengine-x86_64.exe","ce.exe"], [".exe",".ct",".pf"], ["amcache-history","shimcache-history","windows-prefetch","download-history"], "Interactive memory scanner and debugger capable of inspecting and patching process memory."),

        // 2. Proxy DLLs & Sideloading Hijacks
        Sig("proxy-d3d11", "d3d11.dll (Non-System Location)", "proxy-dll", "high", ["d3d11.dll"], [".dll"], ["user-files","windows-processes","application-events"], "Direct3D 11 DLL located outside System32; unsigned copies indicate potential DLL proxying or sideloading.", systemDll: true),
        Sig("proxy-dxgi", "dxgi.dll (Non-System Location)", "proxy-dll", "high", ["dxgi.dll"], [".dll"], ["user-files","windows-processes","application-events"], "DXGI DLL located outside System32; commonly used for overlay hooking or DLL proxying.", systemDll: true),
        Sig("proxy-dinput8", "dinput8.dll (Non-System Location)", "proxy-dll", "high", ["dinput8.dll"], [".dll"], ["user-files","windows-processes"], "DirectInput8 DLL located outside System32; frequently used as a plugin/DLL sideloading proxy.", systemDll: true),
        Sig("proxy-version", "version.dll (Non-System Location)", "proxy-dll", "high", ["version.dll"], [".dll"], ["user-files","windows-processes"], "version.dll located outside System32; one of the most common Windows DLL sideloading targets.", systemDll: true),
        Sig("proxy-winmm", "winmm.dll (Non-System Location)", "proxy-dll", "medium", ["winmm.dll"], [".dll"], ["user-files","windows-processes"], "WinMM DLL outside System32; may indicate DLL proxying or timing/hook wrapping.", systemDll: true),
        Sig("proxy-xinput", "xinput1_3.dll (Non-System Location)", "proxy-dll", "medium", ["xinput1_3.dll"], [".dll"], ["user-files","windows-processes"], "XInput proxy DLL located in a local application directory.", systemDll: true),
        Sig("proxy-d3d10", "d3d10.dll / d3d10_1.dll (Proxy)", "proxy-dll", "high", ["d3d10.dll","d3d10_1.dll"], [".dll"], ["user-files","windows-processes"], "Direct3D 10 DLL outside System32; inspect Authenticode signature and origin.", systemDll: true),
        Sig("proxy-dwmapi", "dwmapi.dll (Non-System Location)", "proxy-dll", "medium", ["dwmapi.dll"], [".dll"], ["user-files","windows-processes"], "DWM API DLL outside System32; potential sideloading wrapper.", systemDll: true),
        Sig("proxy-d3d9", "d3d9.dll (Non-System Location)", "proxy-dll", "medium", ["d3d9.dll"], [".dll"], ["user-files","windows-processes"], "Direct3D 9 DLL outside System32.", systemDll: true),
        Sig("proxy-dsound", "dsound.dll (Non-System Location)", "proxy-dll", "medium", ["dsound.dll"], [".dll"], ["user-files","windows-processes"], "DirectSound DLL outside System32.", systemDll: true),
        Sig("proxy-wtsapi32", "wtsapi32.dll (Non-System Location)", "proxy-dll", "high", ["wtsapi32.dll"], [".dll"], ["user-files","windows-processes"], "WTSAPI32 DLL outside System32.", systemDll: true),
        Sig("proxy-dbghelp", "dbghelp.dll (Non-System Location)", "proxy-dll", "medium", ["dbghelp.dll"], [".dll"], ["user-files","windows-processes"], "Debug Help DLL outside System32; verify Microsoft signature if bundled by an app.", systemDll: true),
        Sig("proxy-msimg32", "msimg32.dll (Non-System Location)", "proxy-dll", "high", ["msimg32.dll"], [".dll"], ["user-files","windows-processes"], "MSIMG32 DLL outside System32; frequent DLL sideloading target.", systemDll: true),
        Sig("proxy-uxtheme", "uxtheme.dll (Non-System Location)", "proxy-dll", "medium", ["uxtheme.dll"], [".dll"], ["user-files","windows-processes"], "UXTheme DLL outside System32.", systemDll: true),

        // 3. Vulnerable Kernel Drivers (BYOVD)
        Sig("byovd-iqvw64e", "iqvw64e.sys (Intel NAL BYOVD)", "byovd-driver", "critical", ["iqvw64e.sys","iqvw64e"], [".sys",".pf"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "Vulnerable Intel network diagnostic driver commonly abused for unsigned kernel mapping (BYOVD)."),
        Sig("byovd-capcom", "capcom.sys (Capcom BYOVD)", "byovd-driver", "critical", ["capcom.sys"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "Known vulnerable driver permitting arbitrary kernel code execution with SMEP disabled."),
        Sig("byovd-gdrv", "gdrv.sys (Gigabyte BYOVD)", "byovd-driver", "critical", ["gdrv.sys"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "Vulnerable Gigabyte driver exposing physical memory read/write primitives (BYOVD)."),
        Sig("byovd-rtcore64", "rtcore64.sys (MSI RTCore64 BYOVD)", "byovd-driver", "high", ["rtcore64.sys","rtcore64"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "Hardware utility driver also documented in BYOVD physical memory research."),
        Sig("byovd-dbutil", "dbutil_2_3.sys (Dell BIOS BYOVD)", "byovd-driver", "critical", ["dbutil_2_3.sys","dbutil_2_3"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "Dell utility driver affected by CVE-2021-21551 enabling arbitrary kernel memory access."),
        Sig("byovd-winring0", "winring0x64.sys (WinRing0 BYOVD)", "byovd-driver", "high", ["winring0x64.sys","winring0.sys","winring0x64"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "Hardware monitoring driver exposing MSR/I/O and physical memory access."),
        Sig("byovd-asio64", "asio64.sys (ASUS AsIO BYOVD)", "byovd-driver", "high", ["asio64.sys","asio2.sys","asio3.sys","asio64"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "ASUS hardware access driver associated with BYOVD escalation advisories."),
        Sig("byovd-physmem", "physmem.sys (Physical Memory Driver)", "byovd-driver", "critical", ["physmem.sys","physmem64.sys"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "Driver exposing raw physical memory access from user space."),
        Sig("byovd-naldrv", "naldrv.sys (Intel NAL Mapper)", "byovd-driver", "critical", ["naldrv.sys","naldrv"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "Intel NAL driver vulnerable to MmMapIoSpace physical memory mapping."),
        Sig("byovd-elrawdisk", "elrawdisk.sys (RawDisk BYOVD)", "byovd-driver", "critical", ["elrawdisk.sys","elrawdisk"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "Driver exposing raw disk sector access from user space."),
        Sig("byovd-ene", "ene.sys (ENE Tech RGB BYOVD)", "byovd-driver", "critical", ["ene.sys","eneio64.sys","enetechnology.sys"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "RGB controller driver exposing physical memory access primitives."),
        Sig("byovd-ntiolib", "NTIOLib_X64.sys (MSI BYOVD)", "byovd-driver", "critical", ["ntiolib_x64.sys","ntiolib.sys"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "MSI utility driver exposing MSR/I/O physical memory access."),
        Sig("byovd-amifldrv", "AMIFLDRV64.sys (AMI Flash BYOVD)", "byovd-driver", "critical", ["amifldrv64.sys","amifldrv32.sys"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "AMI BIOS flash driver sometimes leveraged for SMBIOS/kernel memory modification."),
        Sig("byovd-msio64", "MsIo64.sys / GLCKIo2.sys (BYOVD)", "byovd-driver", "high", ["msio64.sys","glckio2.sys","atszio64.sys"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "Low-level I/O drivers flagged in Windows vulnerable driver blocklists."),
        Sig("byovd-rwdrv", "RwDrv.sys (RWEverything BYOVD)", "byovd-driver", "critical", ["rwdrv.sys","rweverything.exe"], [".sys",".exe"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "Direct PCI/SMBIOS/physical memory driver included in Microsoft's vulnerable driver blocklist."),
        Sig("byovd-asupio", "AsUpIO.sys / AsrDrv (BYOVD)", "byovd-driver", "high", ["asupio.sys","asrdrv106.sys","asrdrv104.sys","asrdrv103.sys"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "Motherboard utility drivers listed in BYOVD advisories."),
        Sig("byovd-zemana", "zam64.sys / truesight.sys (BYOVD)", "byovd-driver", "critical", ["zam64.sys","zamguard64.sys","truesight.sys"], [".sys"], ["amcache-history","shimcache-history","windows-autoruns","windows-usn"], "Signed drivers abused in 'Bring Your Own Vulnerable Driver' process termination tools."),
        Sig("dbk-driver", "DBK64.sys / DBVM (Kernel Memory Driver)", "byovd-driver", "critical", ["dbk64.sys","dbk32.sys","cedriver73.sys","dbvm"], [".sys",".exe"], ["windows-autoruns","amcache-history","shimcache-history","windows-usn"], "Kernel-mode memory access driver and hypervisor module."),

        // 4. Identity Spoofers & Network Manipulation
        Sig("volumeid", "VolumeID (Disk Serial Utility)", "network-spoof", "medium", ["volumeid","volumeid.exe","volumeid64.exe"], [".exe",".pf"], ["amcache-history","shimcache-history","windows-bam-dam"], "Command-line tool modifying NTFS volume serial numbers."),
        Sig("tmac", "TMAC (MAC Address Changer)", "network-spoof", "medium", ["tmac","tmac.exe","tmacv6.exe"], [".exe",".pf"], ["amcache-history","shimcache-history","log-cleaner-traces"], "Network adapter MAC address spoofing utility."),
        Sig("clumsy", "Clumsy (Packet Manipulator)", "network-spoof", "medium", ["clumsy","clumsy.exe"], [".exe",".pf"], ["amcache-history","shimcache-history","windows-bam-dam","windows-prefetch"], "WinDivert-based network packet delay, drop, and throttle simulator."),
        Sig("netlimiter", "NetLimiter", "network-spoof", "low", ["netlimiter","nlclient.exe","nlsvc.exe"], [".exe",".pf"], ["amcache-history","windows-autoruns","windows-prefetch"], "Per-application network bandwidth limiter and firewall monitor."),
        Sig("windivert-driver", "WinDivert Packet Capture Driver", "network-spoof", "medium", ["windivert64.sys","windivert32.sys","windivert.dll"], [".sys",".dll"], ["windows-autoruns","amcache-history","windows-usn","user-files"], "User-mode packet interception driver used by network testing tools."),
        Sig("proxifier", "Proxifier", "network-spoof", "low", ["proxifier.exe","proxifier"], [".exe",".ppx",".pf"], ["amcache-history","windows-bam-dam","windows-prefetch"], "System/per-app SOCKS5 and HTTPS proxy tunneling client."),
        Sig("amidewin", "AMIDEWIN / AFUWIN SMBIOS Tool", "network-spoof", "high", ["amidewinx64.exe","amidewin.exe","afuwinx64.exe","dmiedit.exe"], [".exe",".bat",".pf"], ["amcache-history","shimcache-history","windows-bam-dam","powershell-metadata"], "DMI/SMBIOS firmware utility capable of editing motherboard UUID/serial fields."),
        Sig("macshift", "MacShift / SMAC", "network-spoof", "medium", ["macshift.exe","macchanger","smac.exe","macspoofer"], [".exe",".bat",".pf"], ["amcache-history","windows-bam-dam","powershell-metadata"], "Network adapter MAC address modification tools."),
        Sig("dma-pcileech", "PCILeech / MemProcFS", "network-spoof", "critical", ["pcileech","pcileech.exe","leechcore.dll","vmm.dll","memprocfs","ftd3xx.dll"], [".exe",".dll",".sys"], ["amcache-history","shimcache-history","windows-bam-dam","download-history","windows-usn"], "PCIe FPGA DMA memory acquisition and hardware inspection toolkit."),

        // 5. Trace Cleaners & Anti-Forensics
        Sig("ccleaner", "CCleaner", "anti-forensic", "low", ["ccleaner","ccleaner.exe","ccleaner64.exe"], [".exe",".pf"], ["log-cleaner-traces","windows-prefetch","amcache-history"], "System maintenance tool clearing temporary files, caches, and registry entries."),
        Sig("bleachbit", "BleachBit", "anti-forensic", "medium", ["bleachbit","bleachbit.exe","bleachbit_console.exe"], [".exe",".pf"], ["log-cleaner-traces","windows-prefetch","amcache-history"], "Open-source disk cleaner and free-space shredder."),
        Sig("privazer", "PrivaZer", "anti-forensic", "medium", ["privazer","privazer.exe"], [".exe",".pf"], ["log-cleaner-traces","amcache-history","shimcache-history"], "Deep privacy cleaner capable of clearing USN Journal, Shellbags, and Prefetch artifacts."),
        Sig("eraser", "Eraser (Secure Wipe)", "anti-forensic", "medium", ["eraser","eraser.exe"], [".exe",".pf"], ["log-cleaner-traces","amcache-history","windows-usn"], "Secure file overwrite utility."),
        Sig("sdelete", "SDelete (Sysinternals)", "anti-forensic", "medium", ["sdelete","sdelete.exe","sdelete64.exe"], [".exe",".pf"], ["amcache-history","shimcache-history","windows-bam-dam"], "Microsoft Sysinternals secure file deletion and free-space wipe CLI."),
        Sig("bcwipe", "BCWipe", "anti-forensic", "medium", ["bcwipe","bcwipe.exe"], [".exe",".pf"], ["log-cleaner-traces","amcache-history","shimcache-history"], "Commercial file and swap wiping utility."),
        Sig("wise-disk-cleaner", "Wise Disk Cleaner", "anti-forensic", "low", ["wisediskcleaner","wisecleaner","wisediskcleaner.exe"], [".exe",".pf"], ["log-cleaner-traces","windows-prefetch","amcache-history"], "Disk and temporary file cleanup tool."),
        Sig("revo-uninstaller", "Revo Uninstaller", "anti-forensic", "low", ["revouninstaller","revo.exe","revouninstallerpro.exe"], [".exe",".pf"], ["log-cleaner-traces","amcache-history","windows-prefetch"], "Deep application uninstaller removing leftover registry keys and files."),
        Sig("iobit-uninstaller", "IObit Uninstaller", "anti-forensic", "low", ["iobituninstaller","iobituninstaller.exe"], [".exe",".pf"], ["log-cleaner-traces","amcache-history","windows-prefetch"], "Application uninstaller and leftover cleaner."),
        Sig("cipher", "Cipher.exe (Wipe Free Space)", "anti-forensic", "medium", ["cipher.exe","cipher /w"], [".exe",".pf"], ["amcache-history","powershell-metadata","windows-bam-dam"], "Built-in Windows utility used with /w to overwrite unallocated disk space."),
        Sig("vssadmin", "vssadmin (Shadow Copy Manager)", "anti-forensic", "medium", ["vssadmin","vssadmin.exe"], [".exe",".pf"], ["amcache-history","powershell-metadata","windows-bam-dam"], "Windows Volume Shadow Copy management CLI; deletion of shadow copies can destroy restore points."),
        Sig("wevtutil-clear", "wevtutil.exe (Event Log CLI)", "anti-forensic", "high", ["wevtutil","wevtutil.exe"], [".exe",".pf"], ["powershell-metadata","eventlog-clear-audit","windows-bam-dam"], "Windows Event Log utility used to inspect or clear Security/System event logs."),
        Sig("fsutil-usn-delete", "fsutil USN Journal Delete", "anti-forensic", "critical", ["deletejournal","clear-eventlog"], [".exe",".ps1"], ["powershell-metadata","windows-usn","eventlog-clear-audit"], "Command syntax deleting the NTFS USN change journal or Windows event logs."),
        Sig("forensic-service-stop", "Telemetry Service Stop Command", "anti-forensic", "critical", ["sc stop sysmain","sc stop dps","sc stop pcasvc","sc stop diagtrack","sc stop eventlog","net stop sysmain","net stop dps","net stop pcasvc","net stop eventlog","stop-service sysmain","stop-service dps","stop-service pcasvc","stop-service eventlog"], [".exe",".ps1",".bat"], ["powershell-metadata","windows-security","log-cleaner-traces"], "Command stopping core Windows diagnostic/telemetry services (SysMain, DPS, PcaSvc, EventLog)."),
        Sig("forensic-service-disable", "Telemetry Service Disable Command", "anti-forensic", "high", ["sc config sysmain","sc config dps","sc config pcasvc","sc config diagtrack","sc config eventlog","set-service sysmain","set-service dps","set-service pcasvc","set-service eventlog"], [".exe",".ps1",".bat"], ["powershell-metadata","windows-security","windows-autoruns"], "Command disabling core diagnostic service startup types."),
        Sig("recycle-bin-wipe", "Recycle Bin Metadata Wipe", "anti-forensic", "high", ["clear-recyclebin","rd /s /q c:\\$recycle.bin","rmdir /s /q c:\\$recycle.bin","rd /s /q $recycle.bin","rmdir /s /q $recycle.bin"], [".ps1",".bat"], ["powershell-metadata","windows-usn","log-cleaner-traces"], "Command purging $Recycle.Bin contents and deletion metadata."),
        Sig("timestomp-tools", "BulkFileChanger / SetMace (Timestomping)", "anti-forensic", "high", ["bulkfilechanger.exe","bulkfilechanger","setmace.exe","timestomp.exe","attributechanger"], [".exe",".pf"], ["amcache-history","shimcache-history","windows-bam-dam","windows-prefetch"], "File timestamp (MACB) modification utility."),
        Sig("reg-forensic-wipe", "Telemetry Registry Key Deletion", "anti-forensic", "critical", ["reg delete hklm\\system\\currentcontrolset\\services\\bam","services\\bam\\state","shell\\bagmru","appcompatcache"], [".ps1",".bat",".reg"], ["powershell-metadata","windows-usn","log-cleaner-traces"], "Command deleting BAM, BagMRU, or AppCompatCache telemetry keys."),
        Sig("prefetch-dir-wipe", "Prefetch Directory Purge Command", "anti-forensic", "critical", ["del c:\\windows\\prefetch","remove-item c:\\windows\\prefetch","rd /s /q c:\\windows\\prefetch","rmdir /s /q c:\\windows\\prefetch"], [".ps1",".bat"], ["powershell-metadata","windows-usn","log-cleaner-traces"], "Command purging C:\\Windows\\Prefetch execution history."),

        // 6. Debuggers, Dumpers & Analyzers
        Sig("x64dbg", "x64dbg", "debugger-sniffer", "low", ["x64dbg","x64dbg.exe","x96dbg.exe"], [".exe",".dll",".pf"], ["amcache-history","shimcache-history","windows-bam-dam"], "Open-source 64-bit Windows debugger."),
        Sig("x32dbg", "x32dbg", "debugger-sniffer", "low", ["x32dbg","x32dbg.exe"], [".exe",".dll",".pf"], ["amcache-history","shimcache-history","windows-bam-dam"], "Open-source 32-bit Windows debugger."),
        Sig("ida-pro", "IDA Pro", "debugger-sniffer", "low", ["ida.exe","ida64.exe","idat.exe","idat64.exe"], [".exe",".i64",".idb"], ["amcache-history","shimcache-history","userassist-history"], "Interactive disassembler and binary analysis suite."),
        Sig("ghidra", "Ghidra", "debugger-sniffer", "low", ["ghidra","ghidrarun.bat","ghidra.exe"], [".bat",".exe",".zip"], ["amcache-history","download-history","userassist-history"], "Open-source reverse-engineering and decompilation framework."),
        Sig("reclass", "ReClass.NET", "debugger-sniffer", "medium", ["reclass","reclass.net","reclass.net.exe"], [".exe",".dll",".pf"], ["amcache-history","shimcache-history","windows-bam-dam"], "Live process memory structure & C++ layout inspection tool."),
        Sig("dnspy", "dnSpy", "debugger-sniffer", "low", ["dnspy","dnspy.exe","dnspy-x86.exe"], [".exe",".dll",".pf"], ["amcache-history","shimcache-history","userassist-history"], ".NET assembly debugger and decompiler."),
        Sig("httpdebugger", "HTTP Debugger", "debugger-sniffer", "low", ["httpdebugger","httpdebuggerpro.exe","httpdebugger.exe"], [".exe",".pf"], ["amcache-history","shimcache-history","log-cleaner-traces"], "HTTP/HTTPS web traffic inspector."),
        Sig("fiddler", "Fiddler", "debugger-sniffer", "low", ["fiddler","fiddler.exe","fiddlereverywhere.exe"], [".exe",".pf"], ["amcache-history","shimcache-history","userassist-history"], "HTTP/HTTPS debugging proxy."),
        Sig("wireshark", "Wireshark", "debugger-sniffer", "low", ["wireshark","wireshark.exe","dumpcap.exe"], [".exe",".pcapng",".pf"], ["amcache-history","shimcache-history","userassist-history"], "Network protocol and packet capture analyzer."),
        Sig("scylla", "Scylla / ProcDump", "debugger-sniffer", "medium", ["scylla.exe","scylla_x64.exe","procdump.exe","procdump64.exe"], [".exe",".dmp",".pf"], ["amcache-history","shimcache-history","windows-bam-dam"], "Process memory dump and IAT analysis utilities."),
        Sig("charles-proxy", "Charles Proxy", "debugger-sniffer", "low", ["charles.exe","charlesproxy"], [".exe",".pf"], ["amcache-history","userassist-history"], "HTTP/SSL debugging proxy."),
        Sig("procmon-sysinternals", "Process Monitor (Procmon)", "debugger-sniffer", "low", ["procmon.exe","procmon64.exe","procmon64a.exe","procmon24.sys"], [".exe",".sys",".pml"], ["amcache-history","windows-bam-dam","windows-autoruns"], "Sysinternals real-time file system, registry, and process monitor."),

        // 7. Automation & Hardware Bridges
        Sig("autohotkey", "AutoHotkey (AHK)", "macro-automation", "low", ["autohotkey","autohotkey.exe","autohotkeyu64.exe",".ahk"], [".exe",".ahk",".pf"], ["amcache-history","shimcache-history","windows-usn","download-history"], "Desktop scripting and keyboard/mouse hotkey automation engine."),
        Sig("tinytask", "TinyTask", "macro-automation", "low", ["tinytask","tinytask.exe"], [".exe",".rec",".pf"], ["amcache-history","download-history","windows-bam-dam"], "Lightweight mouse and keyboard macro recorder."),
        Sig("interception-driver", "Interception Input Filter Driver", "macro-automation", "medium", ["interception.dll","install-interception.exe","interception.sys","keyboard.sys","mouse.sys"], [".sys",".dll",".exe"], ["windows-autoruns","amcache-history","shimcache-history","windows-usn"], "Low-level input filter driver for synthetic keyboard/mouse injection."),
        Sig("rawaccel-driver", "RawAccel Input Driver", "macro-automation", "low", ["rawaccel.exe","rawaccel.sys","rawaccel"], [".exe",".sys",".json"], ["windows-autoruns","amcache-history","windows-bam-dam"], "Kernel-level mouse acceleration curve driver."),
        Sig("kmbox-hid", "KMBox HID Serial Controller", "macro-automation", "high", ["kmbox","kmboxnet","kmbox_b","kmbox.dll","kmnet.dll"], [".exe",".dll",".py"], ["amcache-history","download-history","windows-usb-history","windows-usn"], "External hardware mouse/keyboard HID bridge controller."),
        Sig("makcu-hid", "Makcu HID Bridge", "macro-automation", "high", ["makcu","makcu.exe","makcu_flash","makcu_fw"], [".exe",".bin",".py"], ["amcache-history","download-history","windows-usb-history","windows-usn"], "External microcontroller HID bridge device.")
    ];

    internal static IReadOnlyList<DualUseToolEntry> DualUseCatalog { get; } =
    [
        new("processhacker", "Process Hacker", "System & Memory Utilities", "low", false, ["processhacker","processhacker.exe","kprocesshacker.sys"], "Monitors running processes and allows DLL injection and memory inspection.", "Widely used by developers and power users as an advanced Task Manager replacement.", "Informational unless paired with unexplained tampering or unverified binaries."),
        new("systeminformer", "System Informer", "System & Memory Utilities", "low", false, ["systeminformer","systeminformer.exe","ksysteminformer.sys"], "Deep process, service, handle, and memory inspection utility.", "Legitimate open-source system monitoring utility.", "Normal administrative software."),
        new("cheatengine", "Cheat Engine", "System & Memory Utilities", "medium", false, ["cheatengine","cheatengine.exe","cheatengine-x86_64.exe","ce.exe"], "Interactive process memory scanner and debugger.", "Used for single-player experimentation, debugging, and memory structure research.", "Verify whether active usage matches an intentional engineering/testing task."),
        new("x64dbg", "x64dbg", "Debuggers & Analyzers", "low", false, ["x64dbg","x64dbg.exe","x96dbg.exe"], "64-bit binary debugger and disassembly environment.", "Standard reverse-engineering and software debugging utility.", "Normal developer/research tool."),
        new("x32dbg", "x32dbg", "Debuggers & Analyzers", "low", false, ["x32dbg","x32dbg.exe"], "32-bit binary debugger and disassembly tool.", "Standard 32-bit debugging tool.", "Normal developer/research tool."),
        new("reclass", "ReClass.NET", "Debuggers & Analyzers", "medium", false, ["reclass","reclass.net","reclass.net.exe"], "Live memory structure and offset analyzer.", "Used for reverse-engineering and C++ memory layout diagnostics.", "Verify project context if unexpected on a non-developer workstation."),
        new("dnspy", "dnSpy", "Debuggers & Analyzers", "low", false, ["dnspy","dnspy.exe","dnspy-x86.exe"], ".NET assembly debugger and IL decompiler.", "Used by .NET developers for debugging compiled assemblies.", "Normal developer tool."),
        new("ida", "IDA Pro", "Debuggers & Analyzers", "low", false, ["ida.exe","ida64.exe","idat.exe","idat64.exe","idapro"], "Interactive disassembler and static binary analyzer.", "Industry-standard security research and C/C++ analysis tool.", "Normal research tool."),
        new("ghidra", "Ghidra", "Debuggers & Analyzers", "low", false, ["ghidra","ghidrarun.bat","ghidra.exe"], "Open-source software reverse-engineering decompiler.", "Used in security research and computer science.", "Normal research tool."),
        new("procdump", "ProcDump (Sysinternals)", "System & Memory Utilities", "low", false, ["procdump","procdump.exe","procdump64.exe"], "Creates memory dumps (.dmp) of running Windows processes.", "Official Microsoft Sysinternals crash diagnostic tool.", "Standard Sysinternals troubleshooting tool."),
        new("scylla", "Scylla Dumper", "Debuggers & Analyzers", "medium", false, ["scylla","scylla.exe","scylla_x64.exe","scylla_x86.exe"], "Process module dumper and IAT reconstruction tool.", "Used in malware analysis and reverse-engineering labs.", "Verify context if found in Temp/Downloads."),
        new("hxd", "HxD Hex Editor", "System & Memory Utilities", "low", false, ["hxd.exe","hxd64.exe","hxd32.exe"], "Hexadecimal disk and binary file editor.", "Common developer, data recovery, and modding utility.", "Normal binary editing utility."),
        new("die", "Detect It Easy (DIE)", "Debuggers & Analyzers", "low", false, ["die.exe","diel.exe","detect it easy"], "PE packer, entropy, and compiler identification utility.", "Standard malware triage and binary inspection tool.", "Normal triage tool."),
        new("autohotkey", "AutoHotkey (AHK)", "Automation & Input Tools", "low", false, ["autohotkey","autohotkey.exe","autohotkeyu64.exe",".ahk"], "General Windows keyboard/mouse automation and scripting runtime.", "Very common productivity and desktop macro utility.", "Inspect referenced .ahk script path if unexpected."),
        new("tinytask", "TinyTask", "Automation & Input Tools", "low", false, ["tinytask","tinytask.exe"], "Simple desktop macro recorder/player.", "Used to automate repetitive UI clicks.", "Normal automation tool."),
        new("xmouse", "X-Mouse Button Control", "Automation & Input Tools", "low", false, ["xmouse","xmousebuttoncontrol","xmousebuttoncontrol.exe","xmbc"], "Per-application mouse button remapping utility.", "Popular mouse customization tool.", "Normal peripheral utility."),
        new("rzsynapse", "Razer Synapse", "Automation & Input Tools", "low", false, ["rzsynapse","razer synapse","synapse3.exe","razersynapse"], "Official Razer peripheral driver and macro suite.", "Standard vendor peripheral software.", "Normal vendor software."),
        new("lghub", "Logitech G HUB", "Automation & Input Tools", "low", false, ["lghub","lghub.exe","lghub_agent.exe","lghub_updater.exe","logitech g hub"], "Official Logitech peripheral configuration suite.", "Standard vendor peripheral software.", "Normal vendor software."),
        new("icue", "Corsair iCUE", "Automation & Input Tools", "low", false, ["icue","icue.exe","corsair icue"], "Official Corsair RGB, fan, and peripheral suite.", "Standard vendor hardware software.", "Normal vendor software."),
        new("steelseriesgg", "SteelSeries GG / Engine", "Automation & Input Tools", "low", false, ["steelseriesgg","steelseries gg","steelseriesgg.exe","steelseriesengine"], "Official SteelSeries peripheral and audio suite.", "Standard vendor hardware software.", "Normal vendor software."),
        new("clumsy", "Clumsy", "Network & Diagnostics", "medium", false, ["clumsy","clumsy.exe"], "Simulates packet loss, lag, and tampering via WinDivert.", "Used by network engineers to test poor network resilience.", "Verify path and developer intent."),
        new("netlimiter", "NetLimiter", "Network & Diagnostics", "low", false, ["netlimiter","nlclient.exe","nlsvc.exe"], "Per-process bandwidth shaper and network monitor.", "Legitimate traffic monitoring and throttling tool.", "Normal networking utility."),
        new("httpdebugger", "HTTP Debugger", "Network & Diagnostics", "low", false, ["httpdebugger","httpdebuggerpro.exe","httpdebugger.exe"], "Inspects HTTP/HTTPS requests and responses.", "Used by web/API developers.", "Normal HTTP debugging tool."),
        new("fiddler", "Fiddler", "Network & Diagnostics", "low", false, ["fiddler","fiddler.exe","fiddlereverywhere.exe"], "HTTP/HTTPS debugging web proxy.", "Standard web engineering diagnostic proxy.", "Normal HTTP debugging tool."),
        new("wireshark", "Wireshark", "Network & Diagnostics", "low", false, ["wireshark","wireshark.exe","dumpcap.exe"], "Network packet capture and protocol analyzer.", "Standard network troubleshooting tool.", "Normal networking tool."),
        new("charles", "Charles Proxy", "Network & Diagnostics", "low", false, ["charles.exe","charlesproxy","charles proxy"], "HTTP/SSL debugging proxy.", "Used by web/mobile developers.", "Normal HTTP debugging tool."),
        new("cloudflare-warp", "Cloudflare WARP", "Network & Diagnostics", "low", false, ["cloudflare-warp","cloudflare warp","warp-cli.exe","cloudflarewarp.exe"], "Encrypted DNS and WireGuard-based tunnel client.", "Widely used for DNS security and routing.", "Normal networking client."),
        new("anydesk", "AnyDesk", "Remote Administration", "low", false, ["anydesk","anydesk.exe"], "Remote desktop access client.", "Widely used for remote support and device management.", "Normal remote desktop software."),
        new("teamviewer", "TeamViewer", "Remote Administration", "low", false, ["teamviewer","teamviewer.exe","teamviewer_service.exe"], "Remote desktop and file transfer suite.", "Widely used for IT support.", "Normal remote desktop software."),
        new("rustdesk", "RustDesk", "Remote Administration", "low", false, ["rustdesk","rustdesk.exe"], "Open-source remote desktop client.", "Legitimate self-hosted remote support tool.", "Normal remote desktop software."),
        new("vmware", "VMware Workstation / Player", "Virtualization", "low", false, ["vmware","vmware.exe","vmplayer.exe","vmware-vmx.exe","vmtoolsd.exe"], "Hypervisor for running virtual machines.", "Standard engineering, testing, and OS lab tool.", "Normal virtualization software."),
        new("virtualbox", "Oracle VirtualBox", "Virtualization", "low", false, ["virtualbox","virtualbox.exe","vboxmanage.exe","vboxheadless.exe","virtualboxvm.exe"], "Open-source desktop virtualization platform.", "Standard engineering and testing tool.", "Normal virtualization software."),
        new("sandboxie", "Sandboxie / Sandboxie-Plus", "Virtualization", "low", false, ["sandboxie","sandboxie-plus","sandman.exe","sbiectrl.exe","sbiesvc.exe"], "Isolated sandbox container runtime for testing applications.", "Legitimate sandboxing tool for untrusted downloads.", "Normal sandboxing utility."),
        new("winrar", "WinRAR (Archive Context)", "Archive & Portable Tools", "low", true, ["winrar","winrar.exe","rar.exe","unrar.exe"], "Archive activity observed in Downloads, Temp, or removable drives.", "Standard file compression/extraction utility.", "Inspect extracted target path if flagged alongside anomalous files."),
        new("7zip", "7-Zip (Archive Context)", "Archive & Portable Tools", "low", true, ["7z.exe","7zg.exe","7zfm.exe","7-zip","7zip"], "Archive activity observed in Downloads, Temp, or removable drives.", "Open-source file archiver.", "Inspect extracted target path if flagged alongside anomalous files."),
        new("procmon-sysinternals", "Process Monitor (Procmon)", "System & Memory Utilities", "low", false, ["procmon.exe","procmon64.exe","procmon64a.exe"], "Real-time file system, registry, and process monitor.", "Official Microsoft Sysinternals troubleshooting tool.", "Standard Sysinternals diagnostic utility."),
        new("oem-hardware-monitor", "OEM Hardware Monitoring Driver", "System & Memory Utilities", "low", false, ["winring0x64.sys","winring0.sys","rtcore64.sys","asio64.sys","ene.sys","ntiolib_x64.sys","msio64.sys","asupio.sys"], "Validly signed hardware sensor, RGB, or fan-control kernel driver in a standard location.", "Used by LibreHardwareMonitor, motherboard OEM suites, and GPU tuning tools.", "Informational system utility unless unsigned or staged in Temp/Downloads.")
    ];

    internal static IReadOnlyDictionary<string, DualUseToolEntry> DualUseById { get; } =
        DualUseCatalog.ToDictionary(entry => entry.Id, StringComparer.OrdinalIgnoreCase);

    internal static IReadOnlyList<ManualGuideStep> ManualGuideSteps { get; } =
    [
        new("classification", "1. 5-Tier File Classification & Publisher Verification",
            "Fosheptic separates Verified Windows OS files, Trusted 3rd-Party apps, Unsigned Software, System Utilities, and concrete Suspicious Anomalies so normal Microsoft or signed programs never trigger false alarms."),
        new("usn-services", "2. NTFS USN Journal, Recycle Bin & Service Integrity",
            "Review windows-usn, $Recycle.Bin $I metadata, Event 1102/104 clears, and SysMain/DPS/PcaSvc service status to distinguish routine maintenance from abrupt log or telemetry tampering."),
        new("signature-byovd", "3. Authenticode Digest, BYOVD Drivers & Memory Verification",
            "Validate suspicious unsigned binaries, proxy DLLs, or kernel drivers directly in File Inspector or via PowerShell Get-AuthenticodeSignature and Get-FileHash.")
    ];

    internal static IReadOnlyList<IntelSignature> SearchSignatures(string? query, string? category = null)
    {
        IEnumerable<IntelSignature> pool = AllSignatures;
        if (!string.IsNullOrWhiteSpace(category) && !string.Equals(category, "ALL", StringComparison.OrdinalIgnoreCase))
            pool = pool.Where(s => string.Equals(s.Category, category, StringComparison.OrdinalIgnoreCase));

        if (string.IsNullOrWhiteSpace(query))
            return [.. pool];

        var results = new List<(IntelSignature Sig, int Score)>();
        foreach (var sig in pool)
        {
            var blob = string.Join(' ',
                sig.Name, sig.Category, sig.CategoryLabel, sig.Description,
                sig.DetectionMethod, sig.VerifySteps,
                string.Join(' ', sig.Aliases),
                string.Join(' ', sig.Extensions),
                string.Join(' ', sig.Collectors));
            var match = SmartTriage.FuzzyMatch(blob, query, fuzzy: true);
            if (match is not null)
                results.Add((sig, match.Score));
        }

        return results.OrderByDescending(x => x.Score).Select(x => x.Sig).ToList();
    }

    internal static VerificationCommands BuildVerificationCommands(string? fullPath, string? name = null)
    {
        static string StripControl(string? v) =>
            string.IsNullOrEmpty(v) ? string.Empty : new string(v.Where(c => !char.IsControl(c)).ToArray()).Trim();

        static string ShellSafe(string v) =>
            ShellUnsafeRegex().Replace(v, string.Empty).Trim();

        var rawPath = StripControl(fullPath);
        var inferredName = StripControl(name);
        if (inferredName.Length == 0 && rawPath.Length > 0)
        {
            var lastSep = rawPath.LastIndexOfAny(['\\', '/']);
            inferredName = lastSep >= 0 ? rawPath[(lastSep + 1)..] : rawPath;
        }

        var safeExplorerPath = ShellSafe(rawPath);
        var safeUsnName = ShellSafe(inferredName);
        var psPath = rawPath.Replace("'", "''", StringComparison.Ordinal);

        var drive = "C";
        var driveMatch = DriveLetterPrefixRegex().Match(rawPath);
        if (driveMatch.Success) drive = driveMatch.Groups[1].Value.ToUpperInvariant();

        return new(
            safeExplorerPath.Length > 0 ? $"explorer.exe /select,\"{safeExplorerPath}\"" : null,
            psPath.Length > 0 ? $"Get-Item -LiteralPath '{psPath}' | Select-Object FullName,Length,LastWriteTime; Get-AuthenticodeSignature -LiteralPath '{psPath}'; Get-FileHash -LiteralPath '{psPath}' -Algorithm SHA256" : null,
            safeUsnName.Length > 0 ? $"fsutil usn readjournal {drive}: csv | findstr /i \"{safeUsnName}\"" : null,
            rawPath.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase));
    }

    [GeneratedRegex(@"[&|<>^%!;\r\n\0""`$()']", RegexOptions.CultureInvariant)]
    private static partial Regex ShellUnsafeRegex();

    [GeneratedRegex(@"^([A-Za-z]):\\", RegexOptions.CultureInvariant)]
    private static partial Regex DriveLetterPrefixRegex();
}
