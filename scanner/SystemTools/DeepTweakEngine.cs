using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal enum DeepTweakCategory
{
    CpuScheduler,
    GpuDisplay,
    NetworkLatency,
    StorageMemory,
    SafeServices,
    InputVisual
}

internal sealed record DeepTweakDefinition(
    string Id,
    DeepTweakCategory Category,
    string TitleEn,
    string TitleTr,
    string NoteEn,
    string NoteTr,
    string RiskLevel,
    bool InSafePreset,
    bool InGamingPreset,
    bool RequiresRestart);

internal sealed record DeepTweakState(
    DeepTweakDefinition Definition,
    bool IsApplied,
    string CurrentDetail);

internal sealed record DeepTweakActionResult(
    bool Success,
    int AppliedCount,
    int SkippedCount,
    string Summary);

internal sealed record RegistryBackupEntry(
    bool LocalMachine,
    string SubKey,
    string ValueName,
    string ValueKind,
    bool Existed,
    string? PreviousValue);

internal sealed record CommandBackupEntry(
    string Kind,
    string Key,
    string PreviousValue);

internal sealed record DeepTweakBackupItem(
    string TweakId,
    DateTimeOffset SavedAt,
    List<RegistryBackupEntry> RegistryValues,
    List<CommandBackupEntry> CommandStates);

internal sealed record DeepTweakBackupFile(
    DateTimeOffset UpdatedAt,
    Dictionary<string, DeepTweakBackupItem> Items);

internal interface IDeepTweakEnvironment
{
    ulong TotalPhysicalMemoryBytes { get; }
    (bool Exists, object? Value, RegistryValueKind Kind) ReadRegistry(bool localMachine, string subKey, string valueName);
    bool TryWriteRegistry(bool localMachine, string subKey, string valueName, object value, RegistryValueKind kind, out string? error);
    bool TryDeleteRegistryValue(bool localMachine, string subKey, string valueName, out string? error);
    IReadOnlyList<string> GetActiveTcpIpInterfaceSubKeys();
    int? ReadPowerAcIndex(Guid subgroupGuid, Guid settingGuid);
    (bool Success, string Detail) WritePowerAcIndex(Guid subgroupGuid, Guid settingGuid, int value);
    (bool Success, string StdOut, string StdErr) RunSystemExe(string exeName, IReadOnlyList<string> args, int timeoutMs = 6000);
    bool ApplyMouseAccelerationLive(int threshold1, int threshold2, int speed);
}

internal sealed partial class WindowsDeepTweakEnvironment : IDeepTweakEnvironment
{
    internal static readonly WindowsDeepTweakEnvironment Instance = new();

    private const uint SpiSetMouse = 0x0004;
    private const uint SpifUpdateIniFile = 0x01;
    private const uint SpifSendChange = 0x02;

    public ulong TotalPhysicalMemoryBytes
    {
        get
        {
            if (!OperatingSystem.IsWindows()) return 0;
            var (_, total, _) = AutoOptimizerService.ReadMemoryStatus();
            return total;
        }
    }

    public (bool Exists, object? Value, RegistryValueKind Kind) ReadRegistry(bool localMachine, string subKey, string valueName)
    {
        if (!OperatingSystem.IsWindows())
            return (false, null, RegistryValueKind.Unknown);

        try
        {
            var root = localMachine ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKey);
            if (key is null) return (false, null, RegistryValueKind.Unknown);
            var val = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (val is null) return (false, null, RegistryValueKind.Unknown);
            return (true, val, key.GetValueKind(valueName));
        }
        catch
        {
            return (false, null, RegistryValueKind.Unknown);
        }
    }

    public bool TryWriteRegistry(bool localMachine, string subKey, string valueName, object value, RegistryValueKind kind, out string? error)
    {
        error = null;
        if (!OperatingSystem.IsWindows())
        {
            error = "Supported on Windows only.";
            return false;
        }

        try
        {
            var root = localMachine ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKey, writable: true) ?? root.CreateSubKey(subKey, writable: true);
            key.SetValue(valueName, value, kind);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            error = localMachine
                ? $"Administrator privileges required to update HKLM\\{subKey}\\{valueName}."
                : $"Failed to write HKCU\\{subKey}\\{valueName}: {ex.Message}";
            return false;
        }
    }

    public bool TryDeleteRegistryValue(bool localMachine, string subKey, string valueName, out string? error)
    {
        error = null;
        if (!OperatingSystem.IsWindows())
        {
            error = "Supported on Windows only.";
            return false;
        }

        try
        {
            var root = localMachine ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKey, writable: true);
            if (key is null) return true;
            if (key.GetValue(valueName) is not null)
                key.DeleteValue(valueName, throwOnMissingValue: false);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            error = localMachine
                ? $"Administrator privileges required to restore HKLM\\{subKey}\\{valueName}."
                : $"Failed to restore HKCU\\{subKey}\\{valueName}: {ex.Message}";
            return false;
        }
    }

    public IReadOnlyList<string> GetActiveTcpIpInterfaceSubKeys()
    {
        if (!OperatingSystem.IsWindows()) return [];
        const string rootPath = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
        var result = new List<string>();
        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(rootPath);
            if (root is null) return result;

            foreach (var subName in root.GetSubKeyNames())
            {
                try
                {
                    using var nic = root.OpenSubKey(subName);
                    if (nic is null) continue;
                    var dhcpIp = nic.GetValue("DhcpIPAddress")?.ToString();
                    var staticIps = nic.GetValue("IPAddress") as string[];
                    var hasValidIp =
                        (!string.IsNullOrWhiteSpace(dhcpIp) && !string.Equals(dhcpIp, "0.0.0.0", StringComparison.Ordinal)) ||
                        (staticIps is not null && staticIps.Any(ip => !string.IsNullOrWhiteSpace(ip) && !string.Equals(ip, "0.0.0.0", StringComparison.Ordinal)));
                    if (hasValidIp)
                        result.Add($@"{rootPath}\{subName}");
                }
                catch
                {
                    // Skip unreadable interface subkey.
                }
            }
        }
        catch
        {
            // Ignore registry failure.
        }
        return result;
    }

    public (bool Success, string StdOut, string StdErr) RunSystemExe(string exeName, IReadOnlyList<string> args, int timeoutMs = 6000)
    {
        if (!OperatingSystem.IsWindows())
            return (false, string.Empty, "Supported on Windows only.");

        var systemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var exePath = Path.Combine(systemDir, exeName);
        if (!File.Exists(exePath))
            return (false, string.Empty, $"{exeName} not found in System32.");

        try
        {
            var psi = new ProcessStartInfo(exePath)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = systemDir
            };
            foreach (var a in args)
                psi.ArgumentList.Add(a);

            using var proc = Process.Start(psi);
            if (proc is null)
                return (false, string.Empty, $"Failed to start {exeName}.");

            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(); } catch { }
                return (false, string.Empty, $"{exeName} timed out.");
            }

            return (proc.ExitCode == 0, stdoutTask.GetAwaiter().GetResult(), stderrTask.GetAwaiter().GetResult());
        }
        catch (Exception ex) when (ex is Win32Exception or IOException)
        {
            return (false, string.Empty, ex.Message);
        }
    }

    public int? ReadPowerAcIndex(Guid subgroupGuid, Guid settingGuid)
    {
        if (!OperatingSystem.IsWindows())
            return null;

        try
        {
            if (PowerGetActiveScheme(IntPtr.Zero, out var schemePtr) != 0 || schemePtr == IntPtr.Zero)
                return null;
            try
            {
                var scheme = Marshal.PtrToStructure<Guid>(schemePtr);
                var sub = subgroupGuid;
                var setting = settingGuid;
                var rc = PowerReadACValueIndex(IntPtr.Zero, ref scheme, ref sub, ref setting, out var val);
                return rc == 0 ? unchecked((int)val) : null;
            }
            finally
            {
                _ = LocalFree(schemePtr);
            }
        }
        catch
        {
            return null;
        }
    }

    public (bool Success, string Detail) WritePowerAcIndex(Guid subgroupGuid, Guid settingGuid, int value)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "Supported on Windows only.");

        try
        {
            if (PowerGetActiveScheme(IntPtr.Zero, out var schemePtr) != 0 || schemePtr == IntPtr.Zero)
                return (false, "Unable to read active Windows power scheme.");
            try
            {
                var scheme = Marshal.PtrToStructure<Guid>(schemePtr);
                var sub = subgroupGuid;
                var setting = settingGuid;
                var rc = PowerWriteACValueIndex(IntPtr.Zero, ref scheme, ref sub, ref setting, unchecked((uint)value));
                if (rc != 0)
                    return (false, $"PowerWriteACValueIndex failed (0x{rc:X}).");

                var rcActive = PowerSetActiveScheme(IntPtr.Zero, ref scheme);
                return rcActive == 0
                    ? (true, $"AC index set to {value}")
                    : (false, $"PowerSetActiveScheme failed (0x{rcActive:X}).");
            }
            finally
            {
                _ = LocalFree(schemePtr);
            }
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    public bool ApplyMouseAccelerationLive(int threshold1, int threshold2, int speed)
    {
        if (!OperatingSystem.IsWindows())
            return false;
        try
        {
            var mouseParams = new[] { threshold1, threshold2, speed };
            return SystemParametersInfoW(SpiSetMouse, 0, mouseParams, SpifUpdateIniFile | SpifSendChange);
        }
        catch
        {
            return false;
        }
    }

    [DllImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint PowerGetActiveScheme(IntPtr userRootPowerKey, out IntPtr activePolicyGuid);

    [DllImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint PowerReadACValueIndex(
        IntPtr rootPowerKey,
        ref Guid schemeGuid,
        ref Guid subGroupOfPowerSettingsGuid,
        ref Guid powerSettingGuid,
        out uint acValueIndex);

    [DllImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint PowerWriteACValueIndex(
        IntPtr rootPowerKey,
        ref Guid schemeGuid,
        ref Guid subGroupOfPowerSettingsGuid,
        ref Guid powerSettingGuid,
        uint acValueIndex);

    [DllImport("powrprof.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint PowerSetActiveScheme(IntPtr userRootPowerKey, ref Guid schemeGuid);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SystemParametersInfoW(uint uiAction, uint uiParam, int[] pvParam, uint fWinIni);
}

internal sealed class DeepTweakEngine
{
    private const ulong SixteenGibBytes = 16UL * 1024UL * 1024UL * 1024UL;
    private const string SubProcessorGuid = "54533251-82be-4824-96c1-47b60b740d00";
    private const string CoreParkingGuid = "0cc5b647-c1df-4637-891a-dec35c318583";
    private const string UsbSubgroupGuid = "2a737441-1930-4402-8d77-b2bebba308a3";
    private const string UsbSuspendGuid = "48e6b7a6-50f5-4782-a5d4-53bb8f07e226";
    private static readonly Guid SubProcessorGuidObj = new(SubProcessorGuid);
    private static readonly Guid CoreParkingGuidObj = new(CoreParkingGuid);
    private static readonly Guid UsbSubgroupGuidObj = new(UsbSubgroupGuid);
    private static readonly Guid UsbSuspendGuidObj = new(UsbSuspendGuid);
    private const int NtfsLastAccessUserDisabled = unchecked((int)0x80000001);
    private const int NtfsLastAccessSystemManaged = unchecked((int)0x80000002);

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    internal static readonly HashSet<string> ProtectedServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "WinDefend", "Sense", "WdNisSvc", "mpssvc", "SecurityHealthService",
        "wuauserv", "UsoSvc", "WaaSMedicSvc", "BITS", "CryptSvc", "TrustedInstaller",
        "Audiosrv", "AudioEndpointBuilder", "bthserv", "Spooler", "Dhcp", "Dnscache", "NlaSvc"
    };

    internal static readonly (string ServiceName, int TargetStart)[] TelemetrySlimServices =
    [
        ("DiagTrack", 4),
        ("dmwappushservice", 4),
        ("MapsBroker", 3),
        ("Fax", 3),
        ("RemoteRegistry", 4),
        ("RetailDemo", 4),
        ("WerSvc", 3)
    ];

    private static readonly IReadOnlyList<DeepTweakDefinition> Catalog =
    [
        new("cpu-priority-sep", DeepTweakCategory.CpuScheduler,
            "Foreground Scheduler Boost (Win32PrioritySeparation)",
            "Ön Plan Zamanlayıcı Hızlandırma (Win32PrioritySeparation)",
            "Sets Win32PrioritySeparation to 0x26 (short, variable 3:1 foreground boost) for snappier responsiveness.",
            "Daha akıcı tepki süresi için Win32PrioritySeparation değerini 0x26 (kısa, değişken 3:1 ön plan önceliği) yapar.",
            "Safe", InSafePreset: true, InGamingPreset: true, RequiresRestart: false),

        new("cpu-core-parking", DeepTweakCategory.CpuScheduler,
            "Disable CPU Core Parking (AC Power)",
            "CPU Çekirdek Park Etmeyi Kapat (Fişe Takılı)",
            "Sets AC processor minimum unparked cores to 100% via powercfg while leaving battery DC untouched.",
            "Pil (DC) ayarını bozmadan fişe takılıyken (AC) çekirdek park etmeyi kapatır; mikro takılmaları azaltır.",
            "Recommended", InSafePreset: false, InGamingPreset: true, RequiresRestart: false),

        new("cpu-mmcss-games", DeepTweakCategory.CpuScheduler,
            "MMCSS Multimedia & Games Priority",
            "MMCSS Multimedya ve Oyun Önceliği",
            "Sets SystemResponsiveness=10 and Multimedia\\Tasks\\Games GPU/CPU priority to High.",
            "SystemResponsiveness=10 ve Multimedia\\Tasks\\Games GPU/CPU zamanlayıcı önceliğini High yapar.",
            "Safe", InSafePreset: true, InGamingPreset: true, RequiresRestart: false),

        new("cpu-power-throttling", DeepTweakCategory.CpuScheduler,
            "Disable Windows Power Throttling",
            "Windows Güç Kısıtlamasını (Power Throttling) Kapat",
            "Sets PowerThrottlingOff=1 to keep background-adjacent audio/capture threads at full clock speed.",
            "PowerThrottlingOff=1 yaparak ses/kayıt/oyun yardımcı iş parçacıklarının saat hızının düşmesini önler.",
            "Recommended", InSafePreset: false, InGamingPreset: true, RequiresRestart: false),

        new("gpu-gamedvr-off", DeepTweakCategory.GpuDisplay,
            "Disable Xbox GameDVR Background Capture",
            "Xbox GameDVR Arka Plan Kaydını Kapat",
            "Disables background video capture hooks (AppCaptureEnabled=0, GameDVR_Enabled=0) to cut DWM latency.",
            "Arka plan video yakalama kancalarını (AppCaptureEnabled=0, GameDVR_Enabled=0) kapatarak gecikmeyi azaltır.",
            "Safe", InSafePreset: true, InGamingPreset: true, RequiresRestart: false),

        new("gpu-hags-on", DeepTweakCategory.GpuDisplay,
            "Hardware-Accelerated GPU Scheduling (HAGS)",
            "Donanım Hızlandırmalı GPU Zamanlama (HAGS)",
            "Enables HwSchMode=2 so WDDM 2.7+ GPUs schedule video memory directly with lower CPU overhead.",
            "HwSchMode=2 ile uyumlu GPU'ların bellek zamanlamasını doğrudan donanımda yapmasını sağlar.",
            "Safe", InSafePreset: true, InGamingPreset: true, RequiresRestart: true),

        new("gpu-mpo-off", DeepTweakCategory.GpuDisplay,
            "Disable Multi-Plane Overlay (MPO Troubleshooter)",
            "Multi-Plane Overlay (MPO) Kapat (Opsiyonel)",
            "Sets Dwm\\OverlayTestMode=5 to fix multi-monitor/VRR flicker on affected GPU drivers (optional).",
            "Bazı sürücülerde çoklu monitör/VRR titremesini gidermek için OverlayTestMode=5 ayarlar (opsiyonel).",
            "Optional", InSafePreset: false, InGamingPreset: false, RequiresRestart: true),

        new("net-throttling-off", DeepTweakCategory.NetworkLatency,
            "Disable Multimedia Network Throttling",
            "Multimedya Ağ Kısıtlamasını Kapat",
            "Sets NetworkThrottlingIndex=0xFFFFFFFF to prevent Windows multimedia timer packet throttling.",
            "Windows multimedya zamanlayıcısının ağ paketlerini kısıtlamasını engeller (NetworkThrottlingIndex=0xFFFFFFFF).",
            "Safe", InSafePreset: true, InGamingPreset: true, RequiresRestart: true),

        new("net-qos-zero", DeepTweakCategory.NetworkLatency,
            "Remove QoS Reserved Bandwidth Cap",
            "QoS Ayrılmış Bant Genişliği Sınırını Sıfırla",
            "Sets Psched\\NonBestEffortLimit=0 so Windows does not reserve 20% bandwidth for QoS packets.",
            "Windows'un QoS paketleri için %20 bant genişliği ayırmasını kaldırır (NonBestEffortLimit=0).",
            "Safe", InSafePreset: true, InGamingPreset: true, RequiresRestart: false),

        new("net-nagle-off", DeepTweakCategory.NetworkLatency,
            "Disable Nagle's Algorithm (TCPNoDelay)",
            "Nagle Algoritmasını Kapat (TCPNoDelay)",
            "Sets TcpAckFrequency=1 and TCPNoDelay=1 on active IPv4 adapters to reduce small-packet TCP latency.",
            "Etkin IPv4 ağ bağdaştırıcılarında TcpAckFrequency=1 ve TCPNoDelay=1 ayarlayarak TCP gecikmesini düşürür.",
            "Recommended", InSafePreset: false, InGamingPreset: true, RequiresRestart: true),

        new("storage-ntfs-lastaccess", DeepTweakCategory.StorageMemory,
            "Disable NTFS Last-Access Timestamp Writes",
            "NTFS Son Erişim Zaman Damgası Yazımını Kapat",
            "Runs fsutil behavior set disablelastaccess 1 to eliminate extra SSD metadata writes on file reads.",
            "Dosya okumalarında gereksiz SSD metadata yazımlarını kaldırmak için disablelastaccess=1 uygular.",
            "Safe", InSafePreset: true, InGamingPreset: true, RequiresRestart: true),

        new("mem-disable-paging-exec", DeepTweakCategory.StorageMemory,
            "Keep Kernel Drivers in Physical RAM (>=16 GB)",
            "Çekirdek Sürücülerini Fiziksel RAM'de Tut (>=16 GB)",
            "Sets DisablePagingExecutive=1 on systems with >=16 GB RAM so kernel drivers are not paged to disk.",
            "16 GB ve üzeri RAM'li sistemlerde çekirdek kodunun diske sayfalama yapılmasını önler (DisablePagingExecutive=1).",
            "Recommended", InSafePreset: false, InGamingPreset: true, RequiresRestart: true),

        new("storage-hibernation-off", DeepTweakCategory.StorageMemory,
            "Disable Hibernation & Reclaim hiberfil.sys",
            "Hazırda Bekletmeyi Kapat ve hiberfil.sys Alanı Aç",
            "Runs powercfg -h off to reclaim gigabytes of SSD space (optional; disables Fast Startup/Hibernate).",
            "hiberfil.sys dosyasını silerek GB'larca SSD alanı kazandırır (opsiyonel; Hızlı Başlatma ve Hazırda Beklet kapanır).",
            "Optional", InSafePreset: false, InGamingPreset: false, RequiresRestart: false),

        new("svc-telemetry-slim", DeepTweakCategory.SafeServices,
            "Slim Non-Essential Telemetry & Legacy Services",
            "Gereksiz Telemetri ve Eski Servisleri Azalt",
            "Sets DiagTrack, dmwappushservice, RemoteRegistry, RetailDemo, MapsBroker, Fax, WerSvc to Manual/Disabled. Never touches Defender or Windows Update.",
            "DiagTrack, dmwappushservice, RemoteRegistry, RetailDemo, MapsBroker, Fax ve WerSvc servislerini güvenli şekilde sınırlar. Defender ve Windows Update'e dokunmaz.",
            "Safe", InSafePreset: true, InGamingPreset: true, RequiresRestart: false),

        new("svc-bg-uwp-off", DeepTweakCategory.SafeServices,
            "Disable Background UWP Store Apps",
            "Arka Plan UWP Mağaza Uygulamalarını Kapat",
            "Sets GlobalUserDisabled=1 and BackgroundAppGlobalToggle=0 so idle Store apps stop waking CPU/RAM.",
            "Boştaki Mağaza/UWP uygulamalarının arka planda CPU ve RAM tüketmesini durdurur.",
            "Safe", InSafePreset: true, InGamingPreset: true, RequiresRestart: false),

        new("svc-sysmain-manual", DeepTweakCategory.SafeServices,
            "Set SysMain (Superfetch) to Manual for NVMe SSDs",
            "NVMe SSD İçin SysMain (Superfetch) Servisini Elle Yap",
            "Sets SysMain Start=3 (Manual) to stop background disk pre-caching spikes on fast NVMe SSDs (optional).",
            "Hızlı NVMe SSD'lerde SysMain arka plan disk okuma/yazma sıçramalarını durdurur (opsiyonel).",
            "Optional", InSafePreset: false, InGamingPreset: false, RequiresRestart: false),

        new("input-usb-suspend-off", DeepTweakCategory.InputVisual,
            "Disable USB Selective Suspend (AC Power)",
            "USB Seçici Askıya Almayı Kapat (AC Güç)",
            "Disables AC USB hub sleep via powercfg so mice, keyboards, and USB DACs never hitch waking from idle.",
            "Fare, klavye ve USB ses aygıtlarının uyku sonrası gecikme yaşamasını önler.",
            "Recommended", InSafePreset: false, InGamingPreset: true, RequiresRestart: false),

        new("input-raw-mouse", DeepTweakCategory.InputVisual,
            "Raw 1:1 Mouse Input (Disable Pointer Acceleration)",
            "Ham 1:1 Fare Girişi (İşaretçi Hassasiyetini Artır Kapalı)",
            "Sets MouseSpeed=0, MouseThreshold1=0, MouseThreshold2=0 and applies immediately via SystemParametersInfo.",
            "Doğrusal olmayan fare ivmesini kapatarak tutarlı 1:1 imleç/nişan tepkisi sağlar.",
            "Recommended", InSafePreset: false, InGamingPreset: true, RequiresRestart: false),

        new("visual-animations-slim", DeepTweakCategory.InputVisual,
            "Slim Window Animations & Transparency (Keep ClearType)",
            "Pencere Animasyonlarını ve Saydamlığı Azalt (ClearType Korunur)",
            "Disables window transparency & minimize/maximize animations while keeping ClearType font smoothing crisp.",
            "ClearType yazı netliğini bozmadan pencere animasyonlarını ve saydamlık yükünü azaltır.",
            "Safe", InSafePreset: true, InGamingPreset: true, RequiresRestart: false)
    ];

    private readonly IDeepTweakEnvironment _env;

    internal string BackupPath { get; }

    internal DeepTweakEngine(string? backupPath = null, IDeepTweakEnvironment? environment = null)
    {
        BackupPath = string.IsNullOrWhiteSpace(backupPath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FOSHEPTIC", "deep-tweaks-backup.json")
            : backupPath;
        _env = environment ?? WindowsDeepTweakEnvironment.Instance;
    }

    internal static IReadOnlyList<DeepTweakDefinition> GetCatalog() => Catalog;

    internal bool HasBackup()
    {
        var file = ReadBackupFile();
        return file is not null && file.Items.Count > 0;
    }

    internal List<DeepTweakState> ReadAllStates()
    {
        var list = new List<DeepTweakState>(Catalog.Count);
        foreach (var def in Catalog)
            list.Add(ReadTweakState(def));
        return list;
    }

    internal DeepTweakActionResult ApplyTweak(string id)
    {
        var def = FindDefinition(id);
        if (def is null)
            return new(false, 0, 1, $"Unknown tweak ID '{id}'.");

        if (def.Id == "mem-disable-paging-exec" && _env.TotalPhysicalMemoryBytes < SixteenGibBytes)
        {
            var gb = Math.Round(_env.TotalPhysicalMemoryBytes / (1024.0 * 1024.0 * 1024.0), 1);
            return new(false, 0, 1, $"Skipped '{def.TitleEn}': requires >= 16 GB physical RAM (detected {gb:0.0} GB).");
        }

        EnsureBackupCaptured(def);
        var (ok, detail) = ApplyTweakCore(def);
        return ok
            ? new(true, 1, 0, $"Applied '{def.TitleEn}': {detail}")
            : new(false, 0, 1, $"Failed '{def.TitleEn}': {detail}");
    }

    internal DeepTweakActionResult RevertTweak(string id)
    {
        var def = FindDefinition(id);
        if (def is null)
            return new(false, 0, 1, $"Unknown tweak ID '{id}'.");

        var backupFile = ReadBackupFile();
        if (backupFile is not null && backupFile.Items.TryGetValue(def.Id, out var backupItem))
        {
            var (ok, msg) = RestoreBackupItem(backupItem);
            if (ok)
            {
                backupFile.Items.Remove(def.Id);
                WriteBackupFile(backupFile);
                return new(true, 1, 0, $"Reverted '{def.TitleEn}' from backup: {msg}");
            }
            return new(false, 0, 1, $"Could not fully revert '{def.TitleEn}': {msg}");
        }

        var (defOk, defMsg) = RevertToWindowsDefaultCore(def);
        return defOk
            ? new(true, 1, 0, $"Reverted '{def.TitleEn}' to Windows default: {defMsg}")
            : new(false, 0, 1, $"Failed to revert '{def.TitleEn}': {defMsg}");
    }

    internal DeepTweakActionResult ApplyPreset(string presetName)
    {
        var normalized = (presetName ?? string.Empty).Trim().ToLowerInvariant();
        IReadOnlyList<DeepTweakDefinition> targets = normalized switch
        {
            "safe" => Catalog.Where(d => d.InSafePreset).ToList(),
            "gaming" => Catalog.Where(d => d.InGamingPreset).ToList(),
            _ => []
        };

        if (targets.Count == 0)
            return new(false, 0, 0, $"Unknown preset '{presetName}'. Use 'safe' or 'gaming'.");

        var applied = 0;
        var skipped = 0;
        var notes = new List<string>();

        foreach (var def in targets)
        {
            var res = ApplyTweak(def.Id);
            if (res.Success) applied++;
            else
            {
                skipped++;
                notes.Add(res.Summary);
            }
        }

        var summary = $"Preset '{normalized}': {applied} applied, {skipped} skipped.";
        if (notes.Count > 0)
            summary += " " + string.Join(" | ", notes.Take(3));

        return new(applied > 0 || skipped == 0, applied, skipped, summary);
    }

    internal DeepTweakActionResult RestoreAllBackups()
    {
        var backupFile = ReadBackupFile();
        if (backupFile is null || backupFile.Items.Count == 0)
            return new(false, 0, 0, "No saved deep-tweak backups found.");

        var restored = 0;
        var failed = 0;
        var remaining = new Dictionary<string, DeepTweakBackupItem>(StringComparer.OrdinalIgnoreCase);

        foreach (var (id, item) in backupFile.Items)
        {
            var (ok, _) = RestoreBackupItem(item);
            if (ok) restored++;
            else
            {
                failed++;
                remaining[id] = item;
            }
        }

        backupFile.Items.Clear();
        foreach (var kv in remaining)
            backupFile.Items[kv.Key] = kv.Value;
        WriteBackupFile(backupFile);

        return new(failed == 0 && restored > 0, restored, failed,
            $"Restored {restored} deep tweak(s) to original values{(failed > 0 ? $" ({failed} failed — run as Administrator)" : "")}.");
    }

    internal DeepTweakBackupFile? ReadBackupFile()
    {
        try
        {
            if (!File.Exists(BackupPath)) return null;
            using var stream = File.OpenRead(BackupPath);
            return JsonSerializer.Deserialize<DeepTweakBackupFile>(stream, JsonOptions);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    private void WriteBackupFile(DeepTweakBackupFile data)
    {
        var dir = Path.GetDirectoryName(BackupPath);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        var tmp = BackupPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(data with { UpdatedAt = DateTimeOffset.UtcNow }, JsonOptions);
        try
        {
            File.WriteAllBytes(tmp, bytes);
            File.Move(tmp, BackupPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp)) { try { File.Delete(tmp); } catch { } }
        }
    }

    private void EnsureBackupCaptured(DeepTweakDefinition def)
    {
        var file = ReadBackupFile() ?? new DeepTweakBackupFile(DateTimeOffset.UtcNow, new(StringComparer.OrdinalIgnoreCase));
        if (file.Items.ContainsKey(def.Id))
            return;

        var item = CaptureBackupForTweak(def);
        file.Items[def.Id] = item;
        WriteBackupFile(file);
    }

    private DeepTweakBackupItem CaptureBackupForTweak(DeepTweakDefinition def)
    {
        var regEntries = new List<RegistryBackupEntry>();
        var cmdEntries = new List<CommandBackupEntry>();

        void SnapshotReg(bool lm, string subKey, string valName)
        {
            var (exists, val, kind) = _env.ReadRegistry(lm, subKey, valName);
            regEntries.Add(new RegistryBackupEntry(
                lm,
                subKey,
                valName,
                kind.ToString(),
                exists,
                exists ? FormatRegistryValue(val, kind) : null));
        }

        switch (def.Id)
        {
            case "cpu-priority-sep":
                SnapshotReg(true, @"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation");
                break;
            case "cpu-core-parking":
                cmdEntries.Add(new("powercfg-ac", $"{SubProcessorGuid}|{CoreParkingGuid}",
                    (QueryPowerCfgAcIndex(SubProcessorGuid, CoreParkingGuid) ?? 10).ToString(CultureInfo.InvariantCulture)));
                break;
            case "cpu-mmcss-games":
                SnapshotReg(true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "SystemResponsiveness");
                SnapshotReg(true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "GPU Priority");
                SnapshotReg(true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "Priority");
                SnapshotReg(true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "Scheduling Category");
                SnapshotReg(true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "SFIO Priority");
                break;
            case "cpu-power-throttling":
                SnapshotReg(true, @"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff");
                break;
            case "gpu-gamedvr-off":
                SnapshotReg(false, @"System\GameConfigStore", "GameDVR_Enabled");
                SnapshotReg(false, @"System\GameConfigStore", "GameDVR_FSEBehaviorMode");
                SnapshotReg(false, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled");
                break;
            case "gpu-hags-on":
                SnapshotReg(true, @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode");
                break;
            case "gpu-mpo-off":
                SnapshotReg(true, @"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode");
                break;
            case "net-throttling-off":
                SnapshotReg(true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NetworkThrottlingIndex");
                break;
            case "net-qos-zero":
                SnapshotReg(true, @"SOFTWARE\Policies\Microsoft\Windows\Psched", "NonBestEffortLimit");
                break;
            case "net-nagle-off":
                foreach (var iface in _env.GetActiveTcpIpInterfaceSubKeys())
                {
                    SnapshotReg(true, iface, "TcpAckFrequency");
                    SnapshotReg(true, iface, "TCPNoDelay");
                }
                break;
            case "storage-ntfs-lastaccess":
                SnapshotReg(true, @"SYSTEM\CurrentControlSet\Control\FileSystem", "NtfsDisableLastAccessUpdate");
                break;
            case "mem-disable-paging-exec":
                SnapshotReg(true, @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "DisablePagingExecutive");
                break;
            case "storage-hibernation-off":
            {
                var enabled = ReadHibernationEnabled();
                cmdEntries.Add(new("powercfg-hibernate", "hibernate", enabled ? "on" : "off"));
                break;
            }
            case "svc-telemetry-slim":
                foreach (var (svc, _) in TelemetrySlimServices)
                    SnapshotReg(true, $@"SYSTEM\CurrentControlSet\Services\{svc}", "Start");
                break;
            case "svc-bg-uwp-off":
                SnapshotReg(false, @"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled");
                SnapshotReg(false, @"Software\Microsoft\Windows\CurrentVersion\Search", "BackgroundAppGlobalToggle");
                break;
            case "svc-sysmain-manual":
                SnapshotReg(true, @"SYSTEM\CurrentControlSet\Services\SysMain", "Start");
                break;
            case "input-usb-suspend-off":
                cmdEntries.Add(new("powercfg-ac", $"{UsbSubgroupGuid}|{UsbSuspendGuid}",
                    (QueryPowerCfgAcIndex(UsbSubgroupGuid, UsbSuspendGuid) ?? 1).ToString(CultureInfo.InvariantCulture)));
                break;
            case "input-raw-mouse":
                SnapshotReg(false, @"Control Panel\Mouse", "MouseSpeed");
                SnapshotReg(false, @"Control Panel\Mouse", "MouseThreshold1");
                SnapshotReg(false, @"Control Panel\Mouse", "MouseThreshold2");
                break;
            case "visual-animations-slim":
                SnapshotReg(false, @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "EnableTransparency");
                SnapshotReg(false, @"Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects", "VisualFXSetting");
                SnapshotReg(false, @"Control Panel\Desktop\WindowMetrics", "MinAnimate");
                break;
        }

        return new DeepTweakBackupItem(def.Id, DateTimeOffset.UtcNow, regEntries, cmdEntries);
    }

    private (bool Success, string Detail) ApplyTweakCore(DeepTweakDefinition def)
    {
        bool WriteDword(bool lm, string subKey, string valName, int val, List<string> errors)
        {
            if (_env.TryWriteRegistry(lm, subKey, valName, val, RegistryValueKind.DWord, out var err))
                return true;
            if (!string.IsNullOrWhiteSpace(err)) errors.Add(err);
            return false;
        }

        bool WriteString(bool lm, string subKey, string valName, string val, List<string> errors)
        {
            if (_env.TryWriteRegistry(lm, subKey, valName, val, RegistryValueKind.String, out var err))
                return true;
            if (!string.IsNullOrWhiteSpace(err)) errors.Add(err);
            return false;
        }

        var errors = new List<string>();
        switch (def.Id)
        {
            case "cpu-priority-sep":
                return WriteDword(true, @"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation", 0x26, errors)
                    ? (true, "Win32PrioritySeparation = 0x26")
                    : (false, string.Join("; ", errors));

            case "cpu-core-parking":
                return SetPowerCfgAcIndex(SubProcessorGuid, CoreParkingGuid, 100);

            case "cpu-mmcss-games":
            {
                const string mmcss = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";
                const string games = mmcss + @"\Tasks\Games";
                var ok = WriteDword(true, mmcss, "SystemResponsiveness", 10, errors)
                      & WriteDword(true, games, "GPU Priority", 8, errors)
                      & WriteDword(true, games, "Priority", 6, errors)
                      & WriteString(true, games, "Scheduling Category", "High", errors)
                      & WriteString(true, games, "SFIO Priority", "High", errors);
                return ok ? (true, "MMCSS Games High Priority") : (false, string.Join("; ", errors));
            }

            case "cpu-power-throttling":
                return WriteDword(true, @"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff", 1, errors)
                    ? (true, "PowerThrottlingOff = 1")
                    : (false, string.Join("; ", errors));

            case "gpu-gamedvr-off":
            {
                var ok = WriteDword(false, @"System\GameConfigStore", "GameDVR_Enabled", 0, errors)
                      & WriteDword(false, @"System\GameConfigStore", "GameDVR_FSEBehaviorMode", 2, errors)
                      & WriteDword(false, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", 0, errors);
                return ok ? (true, "GameDVR disabled") : (false, string.Join("; ", errors));
            }

            case "gpu-hags-on":
                return WriteDword(true, @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode", 2, errors)
                    ? (true, "HwSchMode = 2 (reboot required)")
                    : (false, string.Join("; ", errors));

            case "gpu-mpo-off":
                return WriteDword(true, @"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode", 5, errors)
                    ? (true, "OverlayTestMode = 5 (reboot required)")
                    : (false, string.Join("; ", errors));

            case "net-throttling-off":
                return WriteDword(true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NetworkThrottlingIndex", unchecked((int)0xFFFFFFFF), errors)
                    ? (true, "NetworkThrottlingIndex = 0xFFFFFFFF")
                    : (false, string.Join("; ", errors));

            case "net-qos-zero":
                return WriteDword(true, @"SOFTWARE\Policies\Microsoft\Windows\Psched", "NonBestEffortLimit", 0, errors)
                    ? (true, "NonBestEffortLimit = 0")
                    : (false, string.Join("; ", errors));

            case "net-nagle-off":
            {
                var ifaces = _env.GetActiveTcpIpInterfaceSubKeys();
                if (ifaces.Count == 0)
                    return (false, "No active IPv4 network interface found.");
                var ok = true;
                foreach (var iface in ifaces)
                {
                    ok &= WriteDword(true, iface, "TcpAckFrequency", 1, errors);
                    ok &= WriteDword(true, iface, "TCPNoDelay", 1, errors);
                }
                return ok ? (true, $"Applied to {ifaces.Count} active IPv4 adapter(s)") : (false, string.Join("; ", errors));
            }

            case "storage-ntfs-lastaccess":
            {
                if (WriteDword(true, @"SYSTEM\CurrentControlSet\Control\FileSystem", "NtfsDisableLastAccessUpdate", NtfsLastAccessUserDisabled, errors))
                    return (true, "NtfsDisableLastAccessUpdate = 0x80000001");

                var (ok, _, err) = _env.RunSystemExe("fsutil.exe", ["behavior", "set", "disablelastaccess", "1"]);
                return ok ? (true, "NTFS disablelastaccess = 1") : (false, string.IsNullOrWhiteSpace(err) ? string.Join("; ", errors) : err.Trim());
            }

            case "mem-disable-paging-exec":
                return WriteDword(true, @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "DisablePagingExecutive", 1, errors)
                    ? (true, "DisablePagingExecutive = 1 (reboot required)")
                    : (false, string.Join("; ", errors));

            case "storage-hibernation-off":
            {
                var (ok, _, err) = _env.RunSystemExe("powercfg.exe", ["-h", "off"]);
                return ok ? (true, "Hibernation disabled (hiberfil.sys removed)") : (false, string.IsNullOrWhiteSpace(err) ? "powercfg -h off failed." : err.Trim());
            }

            case "svc-telemetry-slim":
            {
                var ok = true;
                foreach (var (svc, startVal) in TelemetrySlimServices)
                {
                    if (ProtectedServices.Contains(svc)) continue;
                    var keyPath = $@"SYSTEM\CurrentControlSet\Services\{svc}";
                    var (exists, _, _) = _env.ReadRegistry(true, keyPath, "Start");
                    if (!exists) continue;
                    ok &= WriteDword(true, keyPath, "Start", startVal, errors);
                }
                return ok ? (true, "Telemetry & legacy services slimmed") : (false, string.Join("; ", errors));
            }

            case "svc-bg-uwp-off":
            {
                var ok = WriteDword(false, @"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled", 1, errors)
                      & WriteDword(false, @"Software\Microsoft\Windows\CurrentVersion\Search", "BackgroundAppGlobalToggle", 0, errors);
                return ok ? (true, "Background UWP apps disabled") : (false, string.Join("; ", errors));
            }

            case "svc-sysmain-manual":
                return WriteDword(true, @"SYSTEM\CurrentControlSet\Services\SysMain", "Start", 3, errors)
                    ? (true, "SysMain set to Manual (Start = 3)")
                    : (false, string.Join("; ", errors));

            case "input-usb-suspend-off":
                return SetPowerCfgAcIndex(UsbSubgroupGuid, UsbSuspendGuid, 0);

            case "input-raw-mouse":
            {
                var ok = WriteString(false, @"Control Panel\Mouse", "MouseSpeed", "0", errors)
                      & WriteString(false, @"Control Panel\Mouse", "MouseThreshold1", "0", errors)
                      & WriteString(false, @"Control Panel\Mouse", "MouseThreshold2", "0", errors);
                _ = _env.ApplyMouseAccelerationLive(0, 0, 0);
                return ok ? (true, "Raw 1:1 mouse input applied") : (false, string.Join("; ", errors));
            }

            case "visual-animations-slim":
            {
                var ok = WriteDword(false, @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "EnableTransparency", 0, errors)
                      & WriteDword(false, @"Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects", "VisualFXSetting", 3, errors)
                      & WriteString(false, @"Control Panel\Desktop\WindowMetrics", "MinAnimate", "0", errors);
                return ok ? (true, "Animations & transparency slimmed (ClearType kept)") : (false, string.Join("; ", errors));
            }

            default:
                return (false, "Unsupported tweak ID.");
        }
    }

    private (bool Success, string Detail) RestoreBackupItem(DeepTweakBackupItem item)
    {
        var okAll = true;
        var errors = new List<string>();

        foreach (var reg in item.RegistryValues)
        {
            if (!reg.Existed || reg.PreviousValue is null)
            {
                if (!_env.TryDeleteRegistryValue(reg.LocalMachine, reg.SubKey, reg.ValueName, out var err))
                {
                    okAll = false;
                    if (!string.IsNullOrWhiteSpace(err)) errors.Add(err);
                }
                continue;
            }

            var kind = Enum.TryParse<RegistryValueKind>(reg.ValueKind, out var parsedKind)
                ? parsedKind
                : RegistryValueKind.DWord;

            object restoredVal = kind == RegistryValueKind.DWord && int.TryParse(reg.PreviousValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out var iv)
                ? iv
                : reg.PreviousValue;

            if (!_env.TryWriteRegistry(reg.LocalMachine, reg.SubKey, reg.ValueName, restoredVal, kind, out var wErr))
            {
                okAll = false;
                if (!string.IsNullOrWhiteSpace(wErr)) errors.Add(wErr);
            }
        }

        if (item.TweakId == "input-raw-mouse" && okAll)
        {
            var t1 = ReadMouseInt(item.RegistryValues, "MouseThreshold1", 6);
            var t2 = ReadMouseInt(item.RegistryValues, "MouseThreshold2", 10);
            var sp = ReadMouseInt(item.RegistryValues, "MouseSpeed", 1);
            _ = _env.ApplyMouseAccelerationLive(t1, t2, sp);
        }

        foreach (var cmd in item.CommandStates)
        {
            if (cmd.Kind == "powercfg-ac")
            {
                var parts = cmd.Key.Split('|');
                if (parts.Length == 2 && int.TryParse(cmd.PreviousValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out var idx))
                {
                    var (cmdOk, cmdMsg) = SetPowerCfgAcIndex(parts[0], parts[1], idx);
                    if (!cmdOk) { okAll = false; errors.Add(cmdMsg); }
                }
            }
            else if (cmd.Kind == "fsutil-lastaccess")
            {
                var mode = cmd.PreviousValue is "0" or "1" or "2" or "3" ? cmd.PreviousValue : "2";
                var (cmdOk, _, cmdErr) = _env.RunSystemExe("fsutil.exe", ["behavior", "set", "disablelastaccess", mode]);
                if (!cmdOk) { okAll = false; errors.Add(cmdErr); }
            }
            else if (cmd.Kind == "powercfg-hibernate")
            {
                var flag = string.Equals(cmd.PreviousValue, "on", StringComparison.OrdinalIgnoreCase) ? "on" : "off";
                var (cmdOk, _, cmdErr) = _env.RunSystemExe("powercfg.exe", ["-h", flag]);
                if (!cmdOk) { okAll = false; errors.Add(cmdErr); }
            }
        }

        return okAll ? (true, "Restored original values") : (false, string.Join("; ", errors));
    }

    private (bool Success, string Detail) RevertToWindowsDefaultCore(DeepTweakDefinition def)
    {
        var errors = new List<string>();
        switch (def.Id)
        {
            case "cpu-priority-sep":
                return _env.TryWriteRegistry(true, @"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation", 2, RegistryValueKind.DWord, out var e1)
                    ? (true, "Win32PrioritySeparation = 2") : (false, e1 ?? "Failed");
            case "cpu-core-parking":
                return SetPowerCfgAcIndex(SubProcessorGuid, CoreParkingGuid, 10);
            case "cpu-power-throttling":
                return _env.TryDeleteRegistryValue(true, @"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff", out var e2)
                    ? (true, "PowerThrottlingOff removed") : (false, e2 ?? "Failed");
            case "gpu-mpo-off":
                return _env.TryDeleteRegistryValue(true, @"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode", out var e3)
                    ? (true, "OverlayTestMode removed") : (false, e3 ?? "Failed");
            case "net-throttling-off":
                return _env.TryWriteRegistry(true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NetworkThrottlingIndex", 10, RegistryValueKind.DWord, out var e4)
                    ? (true, "NetworkThrottlingIndex = 10") : (false, e4 ?? "Failed");
            case "net-qos-zero":
                return _env.TryDeleteRegistryValue(true, @"SOFTWARE\Policies\Microsoft\Windows\Psched", "NonBestEffortLimit", out var e5)
                    ? (true, "NonBestEffortLimit removed") : (false, e5 ?? "Failed");
            case "storage-ntfs-lastaccess":
            {
                if (_env.TryWriteRegistry(true, @"SYSTEM\CurrentControlSet\Control\FileSystem", "NtfsDisableLastAccessUpdate", NtfsLastAccessSystemManaged, RegistryValueKind.DWord, out var regErr))
                    return (true, "NtfsDisableLastAccessUpdate = 0x80000002");

                var (ok, _, err) = _env.RunSystemExe("fsutil.exe", ["behavior", "set", "disablelastaccess", "2"]);
                return ok ? (true, "disablelastaccess = 2") : (false, string.IsNullOrWhiteSpace(err) ? (regErr ?? "Failed") : err);
            }
            case "mem-disable-paging-exec":
                return _env.TryWriteRegistry(true, @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "DisablePagingExecutive", 0, RegistryValueKind.DWord, out var e6)
                    ? (true, "DisablePagingExecutive = 0") : (false, e6 ?? "Failed");
            case "storage-hibernation-off":
            {
                var (ok, _, err) = _env.RunSystemExe("powercfg.exe", ["-h", "on"]);
                return ok ? (true, "Hibernation enabled") : (false, err);
            }
            case "svc-sysmain-manual":
                return _env.TryWriteRegistry(true, @"SYSTEM\CurrentControlSet\Services\SysMain", "Start", 2, RegistryValueKind.DWord, out var e7)
                    ? (true, "SysMain = Automatic (2)") : (false, e7 ?? "Failed");
            case "input-usb-suspend-off":
                return SetPowerCfgAcIndex(UsbSubgroupGuid, UsbSuspendGuid, 1);
            case "input-raw-mouse":
            {
                var ok = _env.TryWriteRegistry(false, @"Control Panel\Mouse", "MouseSpeed", "1", RegistryValueKind.String, out var m1)
                      & _env.TryWriteRegistry(false, @"Control Panel\Mouse", "MouseThreshold1", "6", RegistryValueKind.String, out var m2)
                      & _env.TryWriteRegistry(false, @"Control Panel\Mouse", "MouseThreshold2", "10", RegistryValueKind.String, out var m3);
                _ = _env.ApplyMouseAccelerationLive(6, 10, 1);
                if (!ok) errors.AddRange(new[] { m1, m2, m3 }.Where(s => !string.IsNullOrWhiteSpace(s))!);
                return ok ? (true, "Default Windows mouse curve restored") : (false, string.Join("; ", errors));
            }
            default:
                return (false, "No backup found for this tweak.");
        }
    }

    private DeepTweakState ReadTweakState(DeepTweakDefinition def)
    {
        switch (def.Id)
        {
            case "cpu-priority-sep":
            {
                var v = ReadDwordOrNull(true, @"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation");
                return new(def, v is 0x26 or 0x2A, v is null ? "Default" : $"0x{v.Value:X}");
            }
            case "cpu-core-parking":
            {
                var ac = QueryPowerCfgAcIndex(SubProcessorGuid, CoreParkingGuid);
                return new(def, ac == 100, ac is null ? "AC Default" : $"AC {ac}% unparked");
            }
            case "cpu-mmcss-games":
            {
                var sr = ReadDwordOrNull(true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "SystemResponsiveness");
                var pri = ReadDwordOrNull(true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "Priority");
                return new(def, sr is <= 10 && pri >= 6, $"SystemResponsiveness={sr?.ToString() ?? "default"}, Priority={pri?.ToString() ?? "default"}");
            }
            case "cpu-power-throttling":
            {
                var v = ReadDwordOrNull(true, @"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff");
                return new(def, v == 1, v == 1 ? "Disabled (Off=1)" : "Default");
            }
            case "gpu-gamedvr-off":
            {
                var cap = ReadDwordOrNull(false, @"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled");
                var dvr = ReadDwordOrNull(false, @"System\GameConfigStore", "GameDVR_Enabled");
                return new(def, cap == 0 && dvr == 0, $"AppCapture={cap?.ToString() ?? "1"}, GameDVR={dvr?.ToString() ?? "1"}");
            }
            case "gpu-hags-on":
            {
                var v = ReadDwordOrNull(true, @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode");
                return new(def, v == 2, v == 2 ? "Enabled (2)" : v == 1 ? "Disabled (1)" : "Default");
            }
            case "gpu-mpo-off":
            {
                var v = ReadDwordOrNull(true, @"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode");
                return new(def, v == 5, v == 5 ? "MPO Disabled (5)" : "MPO Active (Default)");
            }
            case "net-throttling-off":
            {
                var v = ReadDwordOrNull(true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NetworkThrottlingIndex");
                return new(def, v == unchecked((int)0xFFFFFFFF), v is null ? "Default (10)" : $"0x{unchecked((uint)v.Value):X8}");
            }
            case "net-qos-zero":
            {
                var v = ReadDwordOrNull(true, @"SOFTWARE\Policies\Microsoft\Windows\Psched", "NonBestEffortLimit");
                return new(def, v == 0, v is null ? "Default (20%)" : $"{v}%");
            }
            case "net-nagle-off":
            {
                var ifaces = _env.GetActiveTcpIpInterfaceSubKeys();
                if (ifaces.Count == 0) return new(def, false, "No active IPv4 NIC");
                var allApplied = ifaces.All(i =>
                    ReadDwordOrNull(true, i, "TcpAckFrequency") == 1 &&
                    ReadDwordOrNull(true, i, "TCPNoDelay") == 1);
                return new(def, allApplied, allApplied ? $"Enabled on {ifaces.Count} NIC(s)" : "Default");
            }
            case "storage-ntfs-lastaccess":
            {
                var v = ReadDwordOrNull(true, @"SYSTEM\CurrentControlSet\Control\FileSystem", "NtfsDisableLastAccessUpdate");
                var mode = v is null ? 2 : (v.Value & 0x3);
                var disabled = mode == 1;
                var detail = mode switch
                {
                    1 => "Disabled (0x80000001)",
                    3 => "System Managed (Disabled)",
                    0 => "Enabled (0)",
                    _ => "System Managed (2)"
                };
                return new(def, disabled, detail);
            }
            case "mem-disable-paging-exec":
            {
                var v = ReadDwordOrNull(true, @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "DisablePagingExecutive");
                return new(def, v == 1, v == 1 ? "Locked in RAM (1)" : "Default (0)");
            }
            case "storage-hibernation-off":
            {
                var enabled = ReadHibernationEnabled();
                return new(def, !enabled, enabled ? "Hibernation Enabled (1)" : "Hibernation Off (0)");
            }
            case "svc-telemetry-slim":
            {
                var diag = ReadDwordOrNull(true, @"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start");
                var dmw = ReadDwordOrNull(true, @"SYSTEM\CurrentControlSet\Services\dmwappushservice", "Start");
                return new(def, diag == 4 && (dmw is null or 4), $"DiagTrack Start={diag?.ToString(CultureInfo.InvariantCulture) ?? "Default"}");
            }
            case "svc-bg-uwp-off":
            {
                var g = ReadDwordOrNull(false, @"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled");
                return new(def, g == 1, g == 1 ? "Disabled (1)" : "Allowed (Default)");
            }
            case "svc-sysmain-manual":
            {
                var s = ReadDwordOrNull(true, @"SYSTEM\CurrentControlSet\Services\SysMain", "Start");
                return new(def, s is 3 or 4, s switch { 2 => "Automatic (2)", 3 => "Manual (3)", 4 => "Disabled (4)", _ => "Default" });
            }
            case "input-usb-suspend-off":
            {
                var ac = QueryPowerCfgAcIndex(UsbSubgroupGuid, UsbSuspendGuid);
                return new(def, ac == 0, ac is null ? "AC Default" : ac == 0 ? "Disabled on AC (0)" : $"Enabled on AC ({ac})");
            }
            case "input-raw-mouse":
            {
                var (_, ms, _) = _env.ReadRegistry(false, @"Control Panel\Mouse", "MouseSpeed");
                var isRaw = string.Equals(ms?.ToString()?.Trim(), "0", StringComparison.Ordinal);
                return new(def, isRaw, isRaw ? "Raw 1:1 (MouseSpeed=0)" : $"MouseSpeed={ms ?? "1"}");
            }
            case "visual-animations-slim":
            {
                var tr = ReadDwordOrNull(false, @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "EnableTransparency");
                var (_, ma, _) = _env.ReadRegistry(false, @"Control Panel\Desktop\WindowMetrics", "MinAnimate");
                var slim = tr == 0 && string.Equals(ma?.ToString()?.Trim(), "0", StringComparison.Ordinal);
                return new(def, slim, slim ? "Slimmed" : "Default Visuals");
            }
            default:
                return new(def, false, "Unknown");
        }
    }

    private int? ReadDwordOrNull(bool localMachine, string subKey, string valueName)
    {
        var (exists, val, _) = _env.ReadRegistry(localMachine, subKey, valueName);
        return exists && TryToInt(val, out var i) ? i : null;
    }

    private bool ReadHibernationEnabled()
    {
        var v = ReadDwordOrNull(true, @"SYSTEM\CurrentControlSet\Control\Power", "HibernateEnabled");
        if (v is not null)
            return v.Value != 0;

        var def = ReadDwordOrNull(true, @"SYSTEM\CurrentControlSet\Control\Power", "HibernateEnabledDefault");
        if (def is not null)
            return def.Value != 0;

        var sysDrive = Path.GetPathRoot(Environment.SystemDirectory);
        if (!string.IsNullOrWhiteSpace(sysDrive))
        {
            try { return File.Exists(Path.Combine(sysDrive, "hiberfil.sys")); }
            catch { }
        }
        return false;
    }

    private (bool Success, string Detail) SetPowerCfgAcIndex(string subgroupGuid, string settingGuid, int value)
    {
        if (Guid.TryParse(subgroupGuid, out var sub) && Guid.TryParse(settingGuid, out var setting))
        {
            var (ok, detail) = _env.WritePowerAcIndex(sub, setting, value);
            if (ok) return (true, detail);
        }

        var (ok1, _, err1) = _env.RunSystemExe("powercfg.exe", ["-setacvalueindex", "SCHEME_CURRENT", subgroupGuid, settingGuid, value.ToString(CultureInfo.InvariantCulture)]);
        if (!ok1)
            return (false, string.IsNullOrWhiteSpace(err1) ? "Failed to update AC power index." : err1.Trim());

        var (ok2, _, err2) = _env.RunSystemExe("powercfg.exe", ["-setactive", "SCHEME_CURRENT"]);
        return ok2
            ? (true, $"AC index set to {value}")
            : (false, string.IsNullOrWhiteSpace(err2) ? "Failed to activate power scheme." : err2.Trim());
    }

    private int? QueryPowerCfgAcIndex(string subgroupGuid, string settingGuid)
    {
        if (Guid.TryParse(subgroupGuid, out var sub) && Guid.TryParse(settingGuid, out var setting))
            return _env.ReadPowerAcIndex(sub, setting);
        return null;
    }

    private static DeepTweakDefinition? FindDefinition(string? id) =>
        string.IsNullOrWhiteSpace(id)
            ? null
            : Catalog.FirstOrDefault(d => string.Equals(d.Id, id.Trim(), StringComparison.OrdinalIgnoreCase));

    private static int ReadMouseInt(List<RegistryBackupEntry> entries, string name, int fallback)
    {
        var match = entries.FirstOrDefault(e => string.Equals(e.ValueName, name, StringComparison.OrdinalIgnoreCase));
        return match is not null && int.TryParse(match.PreviousValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : fallback;
    }

    private static bool TryToInt(object? val, out int result)
    {
        result = 0;
        if (val is null) return false;
        if (val is int i) { result = i; return true; }
        try { result = Convert.ToInt32(val, CultureInfo.InvariantCulture); return true; }
        catch { return false; }
    }

    private static string FormatRegistryValue(object? val, RegistryValueKind kind)
    {
        if (val is null) return string.Empty;
        return kind == RegistryValueKind.DWord && TryToInt(val, out var i)
            ? i.ToString(CultureInfo.InvariantCulture)
            : val.ToString() ?? string.Empty;
    }
}
