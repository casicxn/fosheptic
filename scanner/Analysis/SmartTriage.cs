using System.Collections.Concurrent;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Fosheptic.Scanner.Storage;
using Fosheptic.Wire;

namespace Fosheptic.Scanner.Analysis;

internal enum FileClassification
{
    WindowsOS,
    TrustedThirdParty,
    UnsignedSoftware,
    SystemUtility,
    Suspicious
}

internal sealed record SearchMatchResult(
    bool Matched,
    string MatchType,
    int Score,
    IReadOnlyList<string> MatchedTerms);

internal sealed record TriageFindingItem(
    string Kind,
    string Severity,
    string Title,
    string WhyDangerous,
    string ActionHint,
    string DetailNote,
    string DetectionMethod,
    string VerifySteps,
    string Path,
    DateTimeOffset? ObservedAt,
    string SourceId,
    string SourceLabel,
    int EvidenceIndex,
    string? Category,
    string? Subcategory,
    string? RuleId,
    Evidence Item,
    string? Extension,
    FileClassification Classification,
    string ClassificationLabel,
    string ClassificationReason,
    string Publisher,
    string SignatureStatus,
    string FullPath,
    string Sha256,
    string Provenance,
    string SourceTitle)
{
    public string SafetyBadge => SmartTriage.GetPlainSafetyGuidance(Classification, isTurkish: false).SafetyBadge;
    public string PlainExplanation => SmartTriage.GetPlainSafetyGuidance(Classification, isTurkish: false).PlainExplanation;
    public bool SafeToDelete => SmartTriage.GetPlainSafetyGuidance(Classification, isTurkish: false).SafeToDelete;
    public (string SafetyBadge, string PlainExplanation, bool SafeToDelete) GetGuidance(bool isTurkish) =>
        SmartTriage.GetPlainSafetyGuidance(Classification, isTurkish);
}

internal sealed record ThirdPartyAppGroup(
    string Key,
    string DisplayName,
    string? Extension,
    IReadOnlyList<string> Sources,
    string BestPath,
    string? Signature,
    long? RunCount,
    DateTimeOffset? LastObservedAt,
    int Count,
    IReadOnlyList<int> EvidenceIndexes,
    FileClassification Classification,
    string ClassificationLabel,
    string ClassificationReason,
    string Publisher,
    string SignatureStatus,
    string FullPath,
    string Sha256,
    string Provenance,
    DateTimeOffset? ObservedAt,
    string SourceTitle)
{
    public string SafetyBadge => SmartTriage.GetPlainSafetyGuidance(Classification, isTurkish: false).SafetyBadge;
    public string PlainExplanation => SmartTriage.GetPlainSafetyGuidance(Classification, isTurkish: false).PlainExplanation;
    public bool SafeToDelete => SmartTriage.GetPlainSafetyGuidance(Classification, isTurkish: false).SafeToDelete;
}

internal sealed record EvidenceRow(
    int Index,
    Evidence Item,
    string SourceId,
    string SourceLabel,
    string Title,
    string ValueLabel,
    string Description,
    string? Extension,
    string SignatureLabel,
    string ProvenanceLabel,
    bool IsOsNoise,
    bool IsSmartMatch,
    string Priority,
    FileClassification Classification,
    string ClassificationLabel,
    string ClassificationReason,
    string Publisher,
    string SignatureStatus,
    string FullPath,
    string Sha256,
    string Provenance,
    DateTimeOffset? ObservedAt,
    string SourceTitle)
{
    public string SafetyBadge => SmartTriage.GetPlainSafetyGuidance(Classification, isTurkish: false).SafetyBadge;
    public string PlainExplanation => SmartTriage.GetPlainSafetyGuidance(Classification, isTurkish: false).PlainExplanation;
    public bool SafeToDelete => SmartTriage.GetPlainSafetyGuidance(Classification, isTurkish: false).SafeToDelete;
}

internal sealed record SmartTriageResult(
    int RiskScore,
    string VerdictKey,
    string VerdictLabel,
    string VerdictSummary,
    IReadOnlyList<TriageFindingItem> SuspiciousFindings,
    IReadOnlyList<TriageFindingItem> DualUseTools,
    IReadOnlyList<ThirdPartyAppGroup> ThirdPartyApps,
    IReadOnlyList<EvidenceRow> AllRows,
    IReadOnlyList<string> AvailableExtensions,
    int FilteredSystemNoiseCount,
    int WindowsOsCount,
    int TrustedThirdPartyCount,
    int UnsignedSoftwareCount,
    int SystemUtilityCount,
    int SuspiciousCount,
    string ClipboardReport);

internal static partial class SmartTriage
{
    internal static string ClassificationLabel(FileClassification classification) => classification switch
    {
        FileClassification.WindowsOS => "Verified Windows OS",
        FileClassification.TrustedThirdParty => "Trusted 3rd-Party",
        FileClassification.UnsignedSoftware => "Unsigned / Unverified",
        FileClassification.SystemUtility => "System / Admin Tool",
        FileClassification.Suspicious => "Suspicious / Anomalous",
        _ => "Unsigned / Unverified"
    };

    internal static string GetLocalizedClassificationLabel(FileClassification classification, bool isTurkish) =>
        isTurkish
            ? classification switch
            {
                FileClassification.WindowsOS => "Doğrulanmış Windows OS",
                FileClassification.TrustedThirdParty => "Güvenilir 3. Parti Yazılım",
                FileClassification.UnsignedSoftware => "İmzasız / Doğrulanmamış",
                FileClassification.SystemUtility => "Sistem / Yönetici Aracı",
                FileClassification.Suspicious => "Şüpheli / Anomali",
                _ => "İmzasız / Doğrulanmamış"
            }
            : ClassificationLabel(classification);

    /// <summary>
    /// Returns beginner-safe plain-language guidance and deletion permission for a given file classification.
    /// </summary>
    internal static (string SafetyBadge, string PlainExplanation, bool SafeToDelete) GetPlainSafetyGuidance(
        FileClassification cls,
        bool isTurkish) =>
        isTurkish
            ? cls switch
            {
                FileClassification.WindowsOS => (
                    "Güvenli — Sistem Dosyası (Silmeyin)",
                    "Temel Windows işletim sistemi dosyasıdır. Silmek bilgisayarınızın çalışmasını bozabilir.",
                    false),
                FileClassification.TrustedThirdParty => (
                    "Güvenli — Doğrulanmış Uygulama (Koruyun)",
                    "Bilinen bir yayıncı tarafından dijital olarak imzalanmış güvenilir programdır; korumanız önerilir.",
                    false),
                FileClassification.SystemUtility => (
                    "Sistem / Donanım Aracı (Genellikle Güvenli)",
                    "Donanım izleme, bakım veya yönetici aracıdır. Tanıyorsanız bilgisayarınızda kalması normaldir.",
                    false),
                FileClassification.UnsignedSoftware => (
                    "Doğrulanmamış Dosya (Silmeden Kontrol Edin)",
                    "Dijital imzası olmayan normal bir dosya olabilir; yalnızca ne olduğunu bilmiyorsanız silin.",
                    true),
                FileClassification.Suspicious => (
                    "Yüksek Risk — İnceleyin ve Temizleyin",
                    "Bozuk imza, gizli bellek kodu veya şüpheli sürücü/dosya davranışı tespit edildi. Kontrol edip temizleyebilirsiniz.",
                    true),
                _ => (
                    "Doğrulanmamış Dosya (Silmeden Kontrol Edin)",
                    "Dijital imzası olmayan normal bir dosya olabilir; yalnızca ne olduğunu bilmiyorsanız silin.",
                    true)
            }
            : cls switch
            {
                FileClassification.WindowsOS => (
                    "Safe — System File (Do Not Delete)",
                    "Core Windows operating system component. Deleting or moving this file can break Windows.",
                    false),
                FileClassification.TrustedThirdParty => (
                    "Safe — Verified App (Keep)",
                    "Verified application signed by a known publisher. Safe to keep on your PC.",
                    false),
                FileClassification.SystemUtility => (
                    "System / Hardware Tool (Usually Safe)",
                    "Diagnostic, hardware monitoring, or admin utility on your PC. Safe to keep if you recognize it.",
                    false),
                FileClassification.UnsignedSoftware => (
                    "Unverified File (Check Before Deleting)",
                    "Unverified user file — not necessarily dangerous; only delete if you don't recognize it.",
                    true),
                FileClassification.Suspicious => (
                    "High Risk — Review & Clean",
                    "Confirmed security anomaly (broken signature, hidden code in memory, or unverified driver). Review before cleaning.",
                    true),
                _ => (
                    "Unverified File (Check Before Deleting)",
                    "Unverified user file — not necessarily dangerous; only delete if you don't recognize it.",
                    true)
            };

    private sealed record MatchContext(
        string NameRaw,
        string PathRaw,
        string RelRaw,
        string Stem,
        string PathFile,
        string[] PathTokens,
        HashSet<string> TokenSet);

    private sealed record SigHit(
        IntelSignature Sig,
        Evidence Item,
        int Index,
        string? Ext,
        string MatchedAlias,
        int Points);

    private sealed record BehaviorHit(
        string Id,
        string Severity,
        int Points,
        string Title,
        string Description,
        string Source,
        Evidence Item,
        int Index);

    private static readonly ConcurrentDictionary<string, Regex> AliasBoundaryRegexCache = new(StringComparer.OrdinalIgnoreCase);

    private static readonly string[][] SearchSynonymGroups =
    [
        ["usb", "usbstor", "removable", "external", "harici", "flash", "shellbag", "setupapi", "mountpoints", "windows-usb-history", "usb-file-activity"],
        ["inject", "injector", "overlay", "streamproof", "manual-map", "unbacked-exec-memory", "dma", "tamper", "anomaly", "hijack"],
        ["deleted", "silinen", "silinmis", "file-deleted", "recycle", "recycle-bin", "recycle-bin-deleted", "usn", "windows-usn"],
        ["unsigned", "imzasiz", "untrusted", "untrusted-offline", "digest-mismatch"],
        ["memory", "bellek", "ram", "rwx", "manual-map", "unbacked-exec-memory", "inline-hook", "dps-memory-trace", "foreign-module"],
        ["macro", "makro", "autohotkey", "ahk", "tinytask", "interception", "interception-driver", "kmbox", "makcu", "hid"],
        ["defender", "exclusion", "disabled", "tamper", "protection-disable", "defender-status", "defender-exclusion"],
        ["cleaner", "temizleyici", "ccleaner", "bleachbit", "privazer", "sdelete", "cipher", "wevtutil", "eventlog", "1102", "104", "log-cleaner-traces", "eventlog-clear-audit"],
        ["driver", "surucu", "byovd", "sys", "kernel", "7045", "vulnerable-driver-trace", "kernel-service-installed", "kdmapper"],
        ["network", "dns", "clumsy", "netlimiter", "wireshark", "fiddler"],
        ["execution", "calistirma", "prefetch", "amcache", "shimcache", "bam", "dam", "pca", "radar", "muicache", "userassist"],
        ["download", "indirme", "downloads", "download-history", "lnk", "recent"]
    ];

    private static readonly Dictionary<string, string[]> SearchSynonymMap = BuildSynonymMap();

    private static Dictionary<string, string[]> BuildSynonymMap()
    {
        var map = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var group in SearchSynonymGroups)
        {
            var normalized = group.Select(NormalizeSearchText).Where(s => s.Length > 0).ToArray();
            foreach (var term in normalized)
            {
                if (!map.TryGetValue(term, out var set))
                {
                    set = new HashSet<string>(StringComparer.Ordinal);
                    map[term] = set;
                }
                foreach (var alt in normalized)
                {
                    if (!string.Equals(alt, term, StringComparison.Ordinal))
                        set.Add(alt);
                }
            }
        }
        return map.ToDictionary(kv => kv.Key, kv => kv.Value.ToArray(), StringComparer.Ordinal);
    }

    private static readonly IReadOnlyDictionary<string, string> ProvenanceLabels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["windows-process-api"] = "Running Process",
        ["windows-process-module-api"] = "Loaded Process Module",
        ["running-process-install"] = "Running Application Directory",
        ["windows-startup-folder"] = "User Startup Folder",
        ["windows-local-programs"] = "Local Programs",
        ["windows-programdata"] = "ProgramData",
        ["windows-filesystem"] = "File System",
        ["windows-prefetch"] = "Windows Prefetch",
        ["windows-prefetch-directory"] = "Windows Prefetch",
        ["windows-eventlog"] = "Windows Event Log",
        ["windows-application-error-event-log"] = "Application Error (Event 1000)",
        ["windows-wer-report"] = "Windows Error Reporting (Event 1001)",
        ["windows-defender"] = "Microsoft Defender",
        ["defender-status-cmdlet"] = "Defender Status Cmdlet",
        ["windows-defender-exclusions"] = "Defender Exclusions",
        ["windows-security-center"] = "Windows Security Center",
        ["windows-bam-registry"] = "BAM Registry",
        ["windows-dam-registry"] = "DAM Registry",
        ["windows-usb-registry"] = "USBStor Registry",
        ["windows-usb-device-registry"] = "USB Device ID Registry",
        ["windows-registry-run"] = "Run / RunOnce Autorun",
        ["windows-service-registry"] = "Windows Services",
        ["windows-task-scheduler"] = "Task Scheduler",
        ["windows-wmi-subscription"] = "WMI Event Subscription",
        ["windows-powershell-4104"] = "PowerShell Script Log (4104)",
        ["windows-powershell-history"] = "PSReadLine History",
        ["windows-usn-journal"] = "NTFS USN Journal",
        ["windows-downloads-folder"] = "Downloads Folder",
        ["windows-desktop-folder"] = "Desktop Folder",
        ["windows-temp-folder"] = "Temp Directory",
        ["windows-recent-lnk"] = "Recent Items (.lnk)",
        ["windows-cleaner-prefetch"] = "Cleanup Tool Prefetch",
        ["windows-cleaner-uninstall"] = "Installed Software Registry",
        ["windows-cleaner-appdata"] = "LocalAppData Artifact",
        ["windows-security-eventlog"] = "Security Event Log (1102)",
        ["windows-system-eventlog"] = "System Event Log (104)",
        ["windows-usb-recent-lnk"] = "USB Recent Shortcut",
        ["windows-usb-shellbag"] = "USB Shellbag History",
        ["windows-recentdocs-registry"] = "RecentDocs Registry",
        ["windows-mountpoints2"] = "MountPoints2 Registry",
        ["windows-setupapi-log"] = "SetupAPI USB Log",
        ["windows-amcache-hve"] = "Amcache.hve",
        ["windows-amcache-hive"] = "Amcache.hve",
        ["windows-appcompat-store"] = "AppCompat Store",
        ["windows-shimcache-registry"] = "ShimCache (AppCompatCache)",
        ["windows-userassist-registry"] = "UserAssist Registry",
        ["windows-pca-launch"] = "PCA Launch Log",
        ["windows-radar-heap"] = "Windows RADAR Telemetry",
        ["windows-muicache-registry"] = "Windows MuiCache",
        ["windows-feature-appswitched"] = "FeatureUsage AppSwitched",
        ["windows-recycle-bin"] = "Recycle Bin ($I Metadata)",
        ["windows-service-audit"] = "Telemetry Service Audit",
        ["windows-byovd-driver-audit"] = "Kernel Driver / BYOVD Audit",
        ["windows-ntdll-hook-check"] = "ntdll.dll Inline Hook Check",
        ["windows-foreign-module-scan"] = "External Loaded Module Scan",
        ["windows-memory-region-scan"] = "Unbacked Memory Region Scan",
        ["windows-overlay-affinity-scan"] = "Window Display Affinity Scan",
        ["windows-process-anomaly-scan"] = "Process Anomaly Scan",
        ["windows-dns-cache-scan"] = "Windows DNS Resolver Cache",
        ["windows-dps-memory-scan"] = "DPS / PcaSvc Memory Scan",
        ["windows-binary-heuristics"] = "Binary Heuristics & Entropy",
        ["windows-pcie-dma-scan"] = "PCIe DMA Hardware Scan",
        ["windows-input-filter-scan"] = "Input Filter Driver Scan",
        ["windows-system-driver-install"] = "Driver Install Audit (Event 7045)",
        ["windows-binary-integrity-scan"] = "Signed Binary & Memory Integrity",
        ["windows-dll-integrity-scan"] = "DLL Proxy / Export Integrity",
        ["windows-iphlpapi-table"] = "Live TCP/UDP Process Table",
        ["windows-kernel-driver-audit"] = "Loaded Kernel Driver Audit"
    };

    private static readonly IReadOnlyDictionary<string, string> SignatureLabels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["trusted-offline"] = "Trusted Signature",
        ["unsigned"] = "Unsigned",
        ["untrusted-offline"] = "Untrusted Chain",
        ["digest-mismatch"] = "Digest Mismatch",
        ["unavailable"] = "Unavailable"
    };

    private static readonly IReadOnlyDictionary<string, string> ValueLabels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["process"] = "Running Process",
        ["module"] = "Loaded Module",
        ["executable"] = "Executable / Script",
        ["file_metadata"] = "File Metadata",
        ["execution-summary"] = "Execution Record",
        ["execution-record"] = "Execution Record",
        ["usb-device"] = "USB Device",
        ["autorun-entry"] = "Startup Entry",
        ["script-block"] = "PowerShell Script Event",
        ["history-command"] = "PowerShell Command History",
        ["file-change"] = "File Change",
        ["file-created"] = "File Created",
        ["file-deleted"] = "File Deleted",
        ["file-renamed"] = "File Renamed",
        ["file-modified"] = "File Modified",
        ["application-crash"] = "Application Crash",
        ["protection-disable"] = "Protection Disable Pattern",
        ["eventlog-clear"] = "Event Log Clear Pattern",
        ["encoded-launch"] = "Encoded PowerShell Launch",
        ["download-execute"] = "Download & Execute Pattern",
        ["enabled"] = "Enabled",
        ["disabled"] = "Disabled",
        ["hash_budget"] = "Hash Budget Cap",
        ["access_or_io"] = "Access Denied / I/O",
        ["executable-download"] = "Executable Artifact",
        ["plugin-download"] = "Library / DLL Artifact",
        ["script-download"] = "Script Artifact",
        ["archive-download"] = "Archive Artifact",
        ["file-download"] = "Downloaded File",
        ["recent-link"] = "Recent Shortcut (.lnk)",
        ["cleaner-prefetch"] = "Cleanup Tool Execution",
        ["cleaner-installed"] = "Installed Cleanup Utility",
        ["security-log-cleared"] = "Security Log Cleared (1102)",
        ["system-log-cleared"] = "System Log Cleared (104)",
        ["usb-recent-link"] = "Removable Drive Shortcut",
        ["usb-shellbag-navigation"] = "Removable Drive Navigation",
        ["usb-mount-point"] = "External Volume Mount",
        ["recent-doc-open"] = "Recent Executable/Archive",
        ["usb-storage-install"] = "USB Storage Driver Install",
        ["application-file"] = "Amcache Entry",
        ["appcompat-store"] = "AppCompat Entry",
        ["execution-path"] = "ShimCache Execution Path",
        ["gui-launch"] = "UserAssist GUI Launch",
        ["pca-app-launch"] = "PCA App Launch",
        ["radar-heap-diagnosed"] = "RADAR Execution Entry",
        ["muicache-entry"] = "MuiCache Entry",
        ["app-switched"] = "Task Switch Entry",
        ["recycle-bin-deleted"] = "Recycle Bin Deleted File",
        ["service-stopped"] = "Core Telemetry Service Stopped",
        ["service-restarted-recently"] = "Telemetry Service Restarted",
        ["vulnerable-driver-trace"] = "Vulnerable Kernel Driver (BYOVD)",
        ["inline-hook-detected"] = "ntdll.dll Inline Hook",
        ["foreign-module"] = "Unverified External Module",
        ["unbacked-exec-memory"] = "Unbacked Executable Memory",
        ["streamproof-overlay"] = "Capture-Excluded Window Overlay",
        ["suspicious-process"] = "Anomalous / Masquerading Process",
        ["dns-watchlisted-domain"] = "Watchlisted DNS Cache Domain",
        ["dps-memory-trace"] = "Service Memory Execution String",
        ["binary-heuristic-match"] = "Static Binary Heuristic Match",
        ["packed-unsigned-binary"] = "Packed / High-Entropy Unsigned Binary",
        ["defender-exclusion"] = "Defender Scan Exclusion",
        ["dma-pcie-device"] = "PCIe DMA / FPGA Device",
        ["interception-driver"] = "Input Filter Driver",
        ["kernel-service-installed"] = "Non-Standard Kernel Driver (7045)",
        ["signed-binary-patched"] = "Signed Binary Digest / Memory Patch",
        ["dll-hijack-proxy"] = "DLL Proxy / Export Hijack",
        ["network-connection"] = "Active Network Connection",
        ["private-rwx-memory"] = "Private RWX Memory Region",
        ["unsigned-kernel-driver"] = "Unsigned Kernel Driver",
        ["pe-risky-imports"] = "High-Risk PE API Imports"
    };

    private static readonly HashSet<string> WindowsNoiseBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe","explorer.exe","conhost.exe","dllhost.exe","runtimebroker.exe",
        "searchhost.exe","searchapp.exe","searchui.exe","taskhostw.exe","taskhostex.exe",
        "backgroundtaskhost.exe","consent.exe","smartscreen.exe","msmpeng.exe",
        "securityhealthsystray.exe","securityhealthservice.exe","securityhealthhost.exe",
        "audiodg.exe","dwm.exe","csrss.exe","lsass.exe","lsaiso.exe","services.exe",
        "wininit.exe","winlogon.exe","spoolsv.exe","fontdrvhost.exe","sihost.exe",
        "ctfmon.exe","shellexperiencehost.exe","startmenuexperiencehost.exe",
        "textinputhost.exe","applicationframehost.exe","wmiprvse.exe","wmiapsrv.exe",
        "tiworker.exe","trustedinstaller.exe","searchindexer.exe","searchprotocolhost.exe",
        "searchfilterhost.exe","aggregatorhost.exe","nissrv.exe","mpcmdrun.exe",
        "mpdefendercoreservice.exe","sdiagnhost.exe","cleanmgr.exe","msiexec.exe",
        "werfault.exe","wermgr.exe","taskmgr.exe","mmc.exe","compattelrunner.exe",
        "musnotification.exe","musnotificationux.exe","usoclient.exe","usocoreworker.exe",
        "mousocoreworker.exe","wuauserv.exe","wuauclt.exe","devicecensus.exe",
        "upfc.exe","sedlauncher.exe","waasmedicagent.exe","ngentask.exe","ngen.exe",
        "mscorsvw.exe","sppsvc.exe","slui.exe","lockapp.exe","systemsettings.exe",
        "systemsettingsbroker.exe","useroobebroker.exe","pickerhost.exe","openwith.exe",
        "chxsmartscreen.exe","dashost.exe","smss.exe","lsm.exe","vds.exe","vssvc.exe",
        "wbengine.exe","defrag.exe","dismhost.exe","dism.exe","tzsync.exe",
        "dstokenclean.exe","provtool.exe","omadmclient.exe","wudfhost.exe","wlanext.exe",
        "mobsync.exe","prevhost.exe","splwow64.exe","printisolationhost.exe",
        "rdpclip.exe","rdpsa.exe","gamebarpresencewriter.exe","widgets.exe",
        "widgetservice.exe","phoneexperiencehost.exe","yourphone.exe","wlrmdr.exe",
        "logonui.exe","winrshost.exe","netsh.exe","ipconfig.exe","ping.exe",
        "notepad.exe","calc.exe","winver.exe","cmd.exe","powershell.exe","reg.exe"
    };

    private static readonly HashSet<string> ThirdPartyAppSources = new(StringComparer.OrdinalIgnoreCase)
    {
        "windows-processes","user-files","windows-prefetch",
        "windows-bam-dam","amcache-history","shimcache-history","userassist-history",
        "download-history","windows-autoruns","usb-file-activity"
    };

    private static readonly HashSet<string> ConcreteAnomalyRuleIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "byovd-driver-trace", "ntdll-inline-hook", "unsigned-loaded-module",
        "unbacked-exec-memory", "binary-heuristic-match", "dma-pcie-device",
        "packed-unsigned-binary", "suspicious-process", "signed-binary-patched",
        "dll-hijack-proxy", "unsigned-kernel-driver", "pe-risky-imports"
    };

    private static readonly HashSet<string> CriticalGuideValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "vulnerable-driver-trace", "inline-hook-detected", "unbacked-exec-memory",
        "binary-heuristic-match", "dma-pcie-device", "signed-binary-patched",
        "dll-hijack-proxy", "unsigned-kernel-driver"
    };

    private static readonly HashSet<string> CriticalGuideBehaviors = new(StringComparer.OrdinalIgnoreCase)
    {
        "byovd-driver-trace", "ntdll-inline-hook", "unbacked-exec-memory",
        "binary-heuristic-match", "dma-pcie-device", "signed-binary-patched",
        "dll-hijack-proxy", "unsigned-kernel-driver", "unsigned-loaded-module"
    };

    private static readonly IReadOnlyDictionary<string, string> Tier1SigWhy = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["injector-memory"] = "File name matched a tool commonly used to inject code into other running programs.",
        ["proxy-dll"] = "System-style DLL found outside Windows folders; check its publisher and folder before trusting.",
        ["byovd-driver"] = "Unverified or staged low-level driver with direct hardware memory access.",
        ["network-spoof"] = "Tool used to alter hardware IDs or intercept network packets.",
        ["anti-forensic"] = "Tool used to wipe system logs or recent activity history.",
        ["macro-automation"] = "External hardware input bridge or low-level automation module."
    };

    private static readonly IReadOnlyDictionary<string, string> Tier1SigAction = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["injector-memory"] = "Check the file folder in File Inspector; move to Recycle Bin only if unrecognized.",
        ["proxy-dll"] = "Verify the DLL publisher signature and check whether it sits inside a trusted game or app folder.",
        ["byovd-driver"] = "Keep if part of motherboard/GPU software you installed; clean if unknown or in Temp/Downloads.",
        ["network-spoof"] = "Confirm whether you installed this network or hardware tool intentionally.",
        ["anti-forensic"] = "Confirm whether you ran this cleanup utility manually.",
        ["macro-automation"] = "Confirm whether this belongs to your keyboard, mouse, or controller software."
    };

    private static readonly IReadOnlyDictionary<string, (string Why, string Action)> BehaviorMeta =
        new Dictionary<string, (string Why, string Action)>(StringComparer.OrdinalIgnoreCase)
        {
            ["byovd-driver-trace"] = ("Low-level hardware driver in an unverified or temporary folder.", "Check its publisher; move to Recycle Bin if you did not install it."),
            ["ntdll-inline-hook"] = ("Core Windows system function appears modified in process memory.", "Check whether antivirus or game overlays are active before taking action."),
            ["unsigned-loaded-module"] = ("Program loaded a modified or tampered DLL file into memory.", "Inspect the file location or reinstall the affected app."),
            ["unbacked-exec-memory"] = ("Program is running hidden executable code in memory without a matching verified file on disk.", "Close the unknown program and inspect its executable path."),
            ["binary-heuristic-match"] = ("Unverified file in a staging folder matched explicit high-risk indicator strings.", "Review the file name and path; move to Recycle Bin if unrecognized."),
            ["dma-pcie-device"] = ("Specialized hardware PCIe memory/FPGA device identifier detected.", "Safe only if you intentionally use hardware development boards."),
            ["packed-unsigned-binary"] = ("Unverified file in Temp or Downloads is obfuscated/packed and imports sensitive APIs.", "Only keep if you explicitly downloaded and trust the installer."),
            ["suspicious-process"] = ("Program pretends to be a Windows system file from a non-system folder or failed signature validation.", "Inspect the process path and clean if unknown."),
            ["signed-binary-patched"] = ("Broken digital signature — file bytes on disk do not match its original publisher certificate.", "Reinstall the application from the official vendor or clean the damaged file."),
            ["dll-hijack-proxy"] = ("DLL appears structured as an export proxy/hijack sideload alongside an executable.", "Verify the folder and move to Recycle Bin if not part of a known mod you installed."),
            ["unsigned-kernel-driver"] = ("Low-level Windows driver (.sys) running in kernel space without a valid digital signature.", "Verify the driver publisher immediately or clean if unrecognized."),
            ["pe-risky-imports"] = ("Unverified file in Temp or Downloads combines packing/high entropy with process-injection APIs.", "Review its origin and move to Recycle Bin if unrecognized.")
        };

    internal static string ValueLabel(string? value) =>
        value is not null && ValueLabels.TryGetValue(value, out var label) ? label : (value ?? "Metadata Record");

    internal static string SignatureLabel(string? signature) =>
        signature is not null && SignatureLabels.TryGetValue(signature, out var label) ? label : "Unrecorded";

    internal static string ProvenanceLabel(Evidence item) =>
        item.Provenance is not null && ProvenanceLabels.TryGetValue(item.Provenance, out var label)
            ? label
            : (item.Provenance ?? EvidenceAnalysis.TitleFor(item.Source));

    internal static string? ExtractFileExtension(Evidence? item)
    {
        if (item is null) return null;
        foreach (var raw in new[] { item.Name, item.FullPath, item.RelatedName })
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var trimmed = raw.Trim();
            if (trimmed.EndsWith('/') || trimmed.EndsWith('\\')) continue;
            var sep = trimmed.LastIndexOfAny(['\\', '/']);
            var baseName = sep >= 0 ? trimmed[(sep + 1)..] : trimmed;
            var dot = baseName.LastIndexOf('.');
            if (dot <= 0 || dot >= baseName.Length - 1) continue;
            var m = ExtensionSuffixRegex().Match(baseName);
            if (!m.Success) continue;
            var ext = m.Groups[1].Value.ToLowerInvariant();
            if (DigitsOnlyExtRegex().IsMatch(ext)) continue;
            return ext;
        }
        return null;
    }

    internal static string NormalizeSearchText(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        var s = value
            .Replace('İ', 'i')
            .Replace('I', 'i')
            .Replace('ı', 'i')
            .ToLowerInvariant()
            .Replace('ç', 'c')
            .Replace('ć', 'c')
            .Replace('ğ', 'g')
            .Replace('ö', 'o')
            .Replace('ş', 's')
            .Replace('ü', 'u');
        var decomposed = s.Normalize(NormalizationForm.FormD);
        var sb = new StringBuilder(decomposed.Length);
        foreach (var ch in decomposed)
        {
            if (CharUnicodeInfo.GetUnicodeCategory(ch) != UnicodeCategory.NonSpacingMark)
                sb.Append(ch);
        }
        return MultiWhitespaceRegex().Replace(sb.ToString(), " ").Trim();
    }

    internal static SearchMatchResult? FuzzyMatch(string? haystackRaw, string? queryRaw, bool fuzzy = true)
    {
        var qStr = (queryRaw ?? string.Empty).Trim();
        if (qStr.Length == 0)
            return new(true, "exact", 100, []);

        var haystack = NormalizeSearchText(haystackRaw);
        if (haystack.Length == 0) return null;

        var branches = qStr.Split(['|', ','], StringSplitOptions.RemoveEmptyEntries)
            .Select(NormalizeSearchText)
            .Where(b => b.Length > 0)
            .ToArray();
        if (branches.Length == 0)
            return new(true, "exact", 100, []);

        string[]? words = null;
        string[] GetWords() => words ??= TokenizeSearchWords(haystack);
        SearchMatchResult? bestResult = null;

        foreach (var branch in branches)
        {
            var tokens = branch.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0) continue;

            var branchScore = 100;
            var branchType = "exact";
            var matchedTerms = new List<string>();
            var allMatched = true;

            foreach (var token in tokens)
            {
                if (haystack.Contains(token, StringComparison.Ordinal))
                {
                    matchedTerms.Add(token);
                    continue;
                }
                if (!fuzzy)
                {
                    allMatched = false;
                    break;
                }

                var tokenHit = false;
                if (token.Length >= 3 && SearchSynonymMap.TryGetValue(token, out var alts))
                {
                    foreach (var alt in alts)
                    {
                        if (alt.Length >= 3 && haystack.Contains(alt, StringComparison.Ordinal))
                        {
                            tokenHit = true;
                            branchScore = Math.Min(branchScore, 84);
                            if (branchType == "exact") branchType = "synonym";
                            matchedTerms.Add(alt);
                            break;
                        }
                    }
                }

                if (!tokenHit && token.Length >= 4)
                {
                    var maxDist = token.Length <= 6 ? 1 : 2;
                    var bestDist = maxDist + 1;
                    string? bestWord = null;

                    foreach (var w in GetWords())
                    {
                        if (w.Length < 3 || Math.Abs(w.Length - token.Length) > maxDist) continue;
                        var d = BoundedLevenshtein(token, w, maxDist);
                        if (d < bestDist)
                        {
                            bestDist = d;
                            bestWord = w;
                            if (d == 1) break;
                        }
                    }

                    if (bestDist <= maxDist && bestWord is not null)
                    {
                        tokenHit = true;
                        var penalty = bestDist == 1 ? 68 : 54;
                        branchScore = Math.Min(branchScore, penalty);
                        branchType = "fuzzy";
                        matchedTerms.Add(bestWord);
                    }
                }

                if (!tokenHit)
                {
                    allMatched = false;
                    break;
                }
            }

            if (allMatched)
            {
                if (bestResult is null || branchScore > bestResult.Score)
                    bestResult = new(true, branchType, branchScore, matchedTerms);
            }
        }

        return bestResult;
    }

    private static string[] TokenizeSearchWords(string norm)
    {
        var outSet = new HashSet<string>(StringComparer.Ordinal);
        foreach (var part in NonWordSepRegex().Split(norm))
        {
            if (part.Length >= 2) outSet.Add(part);
            foreach (var sub in part.Split(['.', '_', '-'], StringSplitOptions.RemoveEmptyEntries))
            {
                if (sub.Length >= 2) outSet.Add(sub);
            }
        }
        return [.. outSet];
    }

    private static int BoundedLevenshtein(string a, string b, int maxDist)
    {
        var la = a.Length;
        var lb = b.Length;
        if (Math.Abs(la - lb) > maxDist) return maxDist + 1;
        if (string.Equals(a, b, StringComparison.Ordinal)) return 0;
        if (la == 0) return lb;
        if (lb == 0) return la;

        var prev = new int[lb + 1];
        var curr = new int[lb + 1];
        for (var j = 0; j <= lb; j++) prev[j] = j;

        for (var i = 1; i <= la; i++)
        {
            curr[0] = i;
            var rowMin = curr[0];
            var ca = a[i - 1];
            for (var j = 1; j <= lb; j++)
            {
                var cost = ca == b[j - 1] ? 0 : 1;
                var val = Math.Min(Math.Min(prev[j] + 1, curr[j - 1] + 1), prev[j - 1] + cost);
                curr[j] = val;
                if (val < rowMin) rowMin = val;
            }
            if (rowMin > maxDist) return maxDist + 1;
            (prev, curr) = (curr, prev);
        }
        return prev[lb];
    }

    internal static bool IsWindowsSystemNoise(Evidence? item) =>
        item is not null && IsOfficialWindowsOsItem(item, PrepareMatchContext(item));

    private static bool IsOfficialWindowsOsItem(Evidence item, MatchContext ctx)
    {
        // Tampered or digest-mismatched items are never silenced as Windows OS noise.
        if (item.Signature is "digest-mismatch" or "unsigned" or "untrusted-offline")
            return false;
        if (item.Value is "signed-binary-patched" or "dll-hijack-proxy" or "inline-hook-detected" or "unbacked-exec-memory" or "suspicious-process")
            return false;
        if (KernelDriverAuditor.IsSignedOemHardwareMonitorDriver(item.Name, item.Signature, item.FullPath))
            return false;

        if (EvidenceAnalysis.IsOfficialWindowsOrMicrosoft(item))
            return true;

        if (item.Source is "eventlog-clear-audit" or "powershell-metadata" or "defender-status" or "windows-security" or "log-cleaner-traces" or "windows-usb-history" or "usb-file-activity")
            return false;

        var normPath = NormalizePathForOsCheck(item.FullPath);
        if (normPath.Length > 0 && FileTrust.IsWindowsSystemDirectoryPath(normPath))
            return true;

        var hasExplicitNonWindowsPath = normPath.Length > 0
            && !normPath.Contains(@"\windows\", StringComparison.Ordinal)
            && !normPath.Contains(@"\program files\windows defender\", StringComparison.Ordinal)
            && !normPath.Contains(@"\programdata\microsoft\windows defender\", StringComparison.Ordinal)
            && !normPath.Contains(@"\windowsapps\microsoft.", StringComparison.Ordinal)
            && !normPath.Contains(@"\windowsapps\microsoftwindows.", StringComparison.Ordinal);

        if (hasExplicitNonWindowsPath) return false;

        var baseBin = NormalizeBinaryBasename(item, ctx);
        return WindowsNoiseBinaries.Contains(baseBin);
    }

    internal static SmartTriageResult Evaluate(
        ScanReport report,
        EvidenceAnalysis? analysis = null,
        IReadOnlyList<AllowlistRule>? allowlistRules = null)
    {
        var evidence = report.Evidence ?? [];
        var activeAllowlist = allowlistRules ?? LoadAllowlistRulesSafe();
        var contexts = new MatchContext[evidence.Length];
        var isOsFlag = new bool[evidence.Length];
        var isAllowlistedFlag = new bool[evidence.Length];

        var sigHits = new List<SigHit>();
        var seenSigItem = new HashSet<string>(StringComparer.Ordinal);
        var sigFamilyCount = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        var dualUseTools = new List<TriageFindingItem>();
        var seenDualUse = new HashSet<string>(StringComparer.Ordinal);

        for (var i = 0; i < evidence.Length; i++)
        {
            var item = evidence[i];
            var ctx = PrepareMatchContext(item);
            contexts[i] = ctx;
            isOsFlag[i] = IsOfficialWindowsOsItem(item, ctx);

            // Guarantee official Windows / Microsoft files are NEVER matched as signatures or utilities.
            if (isOsFlag[i]) continue;

            if (activeAllowlist.Count > 0 && IsItemAllowlisted(item, activeAllowlist))
                isAllowlistedFlag[i] = true;

            var ext = ExtractFileExtension(item);

            foreach (var sig in ForensicIntelDb.AllSignatures)
            {
                if (isAllowlistedFlag[i]) break;
                if (sig.Category == "byovd-driver" &&
                    KernelDriverAuditor.IsSignedOemHardwareMonitorDriver(item.Name, item.Signature, item.FullPath))
                {
                    continue;
                }

                var matchedAlias = MatchSignatureWithContext(sig, item, ctx);
                if (matchedAlias is null) continue;
                var dedupeKey = $"{sig.Id}:{i}";
                if (!seenSigItem.Add(dedupeKey)) continue;
                sigFamilyCount.TryGetValue(sig.Id, out var count);
                sigFamilyCount[sig.Id] = count + 1;
                var (basePts, extraPts) = sig.Severity switch
                {
                    "critical" => (42, 14),
                    "high" => (26, 8),
                    "low" => (3, 1),
                    _ => (10, 3)
                };
                var points = ForensicIntelDb.DualUseById.ContainsKey(sig.Id)
                    ? (sig.Severity == "high" ? 6 : 0)
                    : (IsTrustedSignedThirdPartyWithoutTamper(item) && sig.Category != "byovd-driver")
                        ? 0
                        : (count == 0 ? basePts : (count <= 2 ? extraPts : 0));
                sigHits.Add(new(sig, item, i, ext, matchedAlias, points));
            }

            foreach (var tool in ForensicIntelDb.DualUseCatalog)
            {
                if (tool.Id == "oem-hardware-monitor" &&
                    !KernelDriverAuditor.IsSignedOemHardwareMonitorDriver(item.Name, item.Signature, item.FullPath))
                {
                    continue;
                }

                var matchedAlias = MatchDualUseWithContext(tool, item, ctx);
                if (matchedAlias is null) continue;
                var dualKey = $"{tool.Id}:{i}";
                if (!seenDualUse.Add(dualKey)) continue;
                dualUseTools.Add(BuildFindingItem(
                    kind: "system-utility",
                    severity: tool.Severity,
                    title: tool.Name,
                    whyDangerous: tool.WhySuspicious,
                    actionHint: tool.RecommendedAction,
                    detailNote: tool.LegitUse,
                    detectionMethod: "System & admin utility catalog match",
                    verifySteps: tool.RecommendedAction,
                    item: item,
                    index: i,
                    category: null,
                    subcategory: tool.Subcategory,
                    ruleId: tool.Id,
                    ext: ext,
                    classification: FileClassification.SystemUtility,
                    classificationReason: $"Matched system/admin utility ({tool.Name}) without tamper anomalies."));
            }
        }

        var behaviors = new List<BehaviorHit>();
        var ruleScoreTotals = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        void AddBehavior(string ruleId, string severity, int basePts, int capPts, string title, string description, Evidence item, int index)
        {
            ruleScoreTotals.TryGetValue(ruleId, out var used);
            var grant = used >= capPts ? 0 : Math.Min(basePts, capPts - used);
            ruleScoreTotals[ruleId] = used + grant;
            behaviors.Add(new(ruleId, severity, grant, title, description, item.Source, item, index));
        }

        var verifiedUsbDrives = UsbForensics.CollectVerifiedUsbDrives(evidence);
        var binaryCorroboration = BuildBinaryCorroborationMap(evidence);

        for (var i = 0; i < evidence.Length; i++)
        {
            var item = evidence[i];
            if (isOsFlag[i]) continue; // Official Windows/Microsoft files NEVER trigger behavioral anomaly findings!
            if (isAllowlistedFlag[i]) continue;
            if (IsTrustedSignedThirdPartyWithoutTamper(item)) continue;

            var ext = ExtractFileExtension(item);
            var nameOrPath = item.Name ?? item.FullPath ?? EvidenceAnalysis.TitleFor(item.Source);

            if (item.Source == "windows-usb-history")
            {
                var usbInfo = UsbForensics.ParseVidPid($"{item.Name} {item.FullPath}");
                if (usbInfo is { IsDmaBridge: true })
                {
                    AddBehavior(
                        "dma-pcie-device",
                        "high",
                        30,
                        40,
                        "DMA / FPGA Hardware Controller Detected",
                        $"{usbInfo.Vendor} (VID_{usbInfo.Vid}{(usbInfo.Pid != "—" ? " / PID_" + usbInfo.Pid : "")}) device recorded.",
                        item, i);
                }
            }

            if (item.Signature == "digest-mismatch")
            {
                AddBehavior("signed-binary-patched", "critical", 42, 65,
                    $"Signed binary digest mismatch ({nameOrPath})",
                    $"{nameOrPath} failed offline Authenticode digest verification ({item.FullPath ?? ""}).", item, i);
            }

            if (EvidenceAnalysis.IsProcessSource(item.Source) && item.Provenance == "windows-process-module-api" &&
                item.Signature == "digest-mismatch")
            {
                AddBehavior("unsigned-loaded-module", "high", 28, 42,
                    $"Tampered module loaded in running process ({nameOrPath})",
                    $"{nameOrPath} loaded with invalid signature digest ({item.FullPath ?? ""}).",
                    item, i);
            }

            if (item.Value == "vulnerable-driver-trace")
            {
                if (KernelDriverAuditor.IsSignedOemHardwareMonitorDriver(item.Name, item.Signature, item.FullPath))
                {
                    const string oemToolId = "oem-hardware-monitor";
                    if (seenDualUse.Add($"{oemToolId}:{i}") &&
                        ForensicIntelDb.DualUseById.TryGetValue(oemToolId, out var oemRef))
                    {
                        dualUseTools.Add(BuildFindingItem(
                            kind: "system-utility",
                            severity: "low",
                            title: $"{oemRef.Name} ({nameOrPath})",
                            whyDangerous: oemRef.WhySuspicious,
                            actionHint: oemRef.RecommendedAction,
                            detailNote: oemRef.LegitUse,
                            detectionMethod: "Signed OEM hardware driver signature check",
                            verifySteps: oemRef.RecommendedAction,
                            item: item,
                            index: i,
                            category: null,
                            subcategory: oemRef.Subcategory,
                            ruleId: oemRef.Id,
                            ext: ext,
                            classification: FileClassification.SystemUtility,
                            classificationReason: "Validly signed OEM hardware monitoring driver in standard folder (informational utility)."));
                    }
                }
                else
                {
                    AddBehavior("byovd-driver-trace", "critical", 40, 60, "Known Vulnerable Driver (BYOVD) Trace", $"{nameOrPath}{(item.RelatedName is not null ? " (" + item.RelatedName + ")" : "")} — Matched known BYOVD driver trace.", item, i);
                }
            }

            if (item.Value == "inline-hook-detected")
                AddBehavior("ntdll-inline-hook", "critical", 40, 60, "ntdll.dll Inline Hook Detected", $"{nameOrPath} — {item.FullPath ?? "Inline hook prologue detected in ntdll.dll export."}", item, i);

            if (item.Value == "unbacked-exec-memory")
                AddBehavior("unbacked-exec-memory", "critical", 44, 66, "Unbacked Executable Memory Region", $"{nameOrPath} — {item.FullPath ?? "Private executable PE/RWX memory without backing disk file."}", item, i);

            if (item.Value == "binary-heuristic-match" &&
                (item.Signature == "digest-mismatch" || !FileTrust.IsStandardSoftwareDirectoryPath(NormalizeEvidencePath(item.FullPath))))
                AddBehavior("binary-heuristic-match", "critical", 42, 64, "Binary Heuristic Indicator Match", $"{nameOrPath}{(item.RelatedName is not null ? " [" + item.RelatedName + "]" : "")} — Unsigned binary matched suspicious static indicator rules.", item, i);

            if (item.Value == "dma-pcie-device")
                AddBehavior("dma-pcie-device", "critical", 40, 60, "PCIe DMA / FPGA Device Detected", $"{nameOrPath} — {item.FullPath ?? "Hardware FPGA/DMA bridge detected."}", item, i);

            if (item.Value == "packed-unsigned-binary" && IsHighConfidenceStagingBinaryAnomaly(item, binaryCorroboration))
                AddBehavior("packed-unsigned-binary", "high", 24, 38, "Packed / High-Entropy Unsigned Binary", $"{nameOrPath}{(item.RelatedName is not null ? " [" + item.RelatedName + "]" : "")} — Unsigned staging executable combines packer/entropy with risk indicators.", item, i);

            if (item.Value == "suspicious-process" &&
                (item.Signature == "digest-mismatch" ||
                 (!string.IsNullOrEmpty(item.FullPath) && item.FullPath.Contains("masquerading", StringComparison.OrdinalIgnoreCase))))
                AddBehavior("suspicious-process", "high", 28, 44, "Anomalous / Masquerading Process", $"{nameOrPath} — {item.FullPath ?? "Process masquerades system binary name."}", item, i);

            if (item.Value == "signed-binary-patched")
                AddBehavior("signed-binary-patched", "critical", 42, 64, $"Signed Binary Integrity Mismatch ({nameOrPath})", item.FullPath ?? $"{nameOrPath} failed disk/memory integrity check.", item, i);

            if (item.Value == "dll-hijack-proxy")
                AddBehavior("dll-hijack-proxy", "critical", 40, 60, $"DLL Proxy / Export Hijack ({nameOrPath})", item.FullPath ?? $"{nameOrPath} exhibited proxy/hijack indicators.", item, i);

            if (item.Value == "unsigned-kernel-driver")
                AddBehavior("unsigned-kernel-driver", "critical", 38, 56, $"Unsigned Loaded Kernel Driver ({nameOrPath})", item.FullPath ?? $"{nameOrPath} loaded without valid Authenticode signature.", item, i);

            if (item.Value == "pe-risky-imports" && IsHighConfidenceStagingBinaryAnomaly(item, binaryCorroboration))
                AddBehavior("pe-risky-imports", "high", 26, 42, $"Unsigned PE With High-Risk Imports ({nameOrPath})", $"{nameOrPath}{(item.RelatedName is not null ? " [" + item.RelatedName + "]" : "")} imports high-risk Win32 APIs in staging path.", item, i);
        }

        // System utilities from IntelSignatures (that map into DualUseTools)
        foreach (var h in sigHits)
        {
            var cat = h.Sig.Category;
            var isNonExclusiveUtility = cat is "debugger-sniffer" or "macro-automation" ||
                (cat == "injector-memory" && h.Sig.Id is "processhacker" or "systeminformer" or "cheatengine");
            if (!isNonExclusiveUtility) continue;
            if (h.Sig.Category == "macro-automation" && h.Sig.Severity == "high") continue;

            var toolId = ForensicIntelDb.DualUseToolIdAliases.TryGetValue(h.Sig.Id, out var aliased) ? aliased : h.Sig.Id;
            if (h.Sig.Id == "scylla" && h.MatchedAlias.Contains("procdump", StringComparison.OrdinalIgnoreCase))
                toolId = "procdump";

            var dualKey = $"{toolId}:{h.Index}";
            if (!seenDualUse.Add(dualKey)) continue;

            ForensicIntelDb.DualUseById.TryGetValue(toolId, out var catalogRef);
            var toolName = catalogRef?.Name ?? h.Sig.Name;
            dualUseTools.Add(BuildFindingItem(
                kind: "system-utility",
                severity: catalogRef?.Severity ?? h.Sig.Severity,
                title: toolName,
                whyDangerous: catalogRef?.WhySuspicious ?? h.Sig.Description,
                actionHint: catalogRef?.RecommendedAction ?? "Verify authorized administrative or developer use.",
                detailNote: catalogRef?.LegitUse ?? "Standard administrative, debugging, or developer software.",
                detectionMethod: h.Sig.DetectionMethod,
                verifySteps: h.Sig.VerifySteps,
                item: h.Item,
                index: h.Index,
                category: cat,
                subcategory: catalogRef?.Subcategory ?? h.Sig.CategoryLabel,
                ruleId: toolId,
                ext: h.Ext,
                classification: FileClassification.SystemUtility,
                classificationReason: $"Recognized system/admin utility ({toolName})."));
        }

        // Tier 5 SuspiciousFindings: concrete anomalies & high-risk non-dual-use signatures only
        var suspiciousFindings = new List<TriageFindingItem>();
        var seenTier1 = new HashSet<string>(StringComparer.Ordinal);

        foreach (var h in sigHits)
        {
            if (!CanItemBeMarkedSuspicious(h.Item))
                continue;

            if (h.Sig.Category == "proxy-dll" &&
                h.Item.Signature != "digest-mismatch" &&
                h.Item.Value is not "dll-hijack-proxy" and not "binary-heuristic-match")
            {
                // Filename-only proxy DLL match in Downloads/Desktop/User dirs without tamper evidence stays UnsignedSoftware.
                var keyCheck = NormalizeEvidencePath(h.Item.FullPath);
                var hasCorroboratedTamper =
                    (!string.IsNullOrWhiteSpace(keyCheck) && binaryCorroboration.TryGetValue(keyCheck, out var pf) && pf.HasTamperOrHeuristic) ||
                    (!string.IsNullOrWhiteSpace(h.Item.Name) && binaryCorroboration.TryGetValue(h.Item.Name, out var nf) && nf.HasTamperOrHeuristic);
                if (!hasCorroboratedTamper)
                    continue;
            }

            var isCriticalMacro = h.Sig.Category == "macro-automation" && h.Sig.Severity == "high";
            var isAnomalyCategory = h.Sig.Category is "injector-memory" or "proxy-dll" or "byovd-driver" or "network-spoof" or "anti-forensic";
            if (!isAnomalyCategory && !isCriticalMacro) continue;
            if (h.Sig.Severity is not ("critical" or "high")) continue;
            if (!isCriticalMacro && ForensicIntelDb.DualUseById.ContainsKey(h.Sig.Id)) continue;

            var key = $"{h.Sig.Name}::{h.Index}";
            if (!seenTier1.Add(key)) continue;

            suspiciousFindings.Add(BuildFindingItem(
                kind: "signature",
                severity: h.Sig.Severity,
                title: h.Sig.Name,
                whyDangerous: Tier1SigWhy.TryGetValue(h.Sig.Category, out var why) ? why : h.Sig.Description,
                actionHint: Tier1SigAction.TryGetValue(h.Sig.Category, out var act) ? act : "Inspect folder location and digital signature.",
                detailNote: h.Sig.Description,
                detectionMethod: h.Sig.DetectionMethod,
                verifySteps: h.Sig.VerifySteps,
                item: h.Item,
                index: h.Index,
                category: h.Sig.Category,
                subcategory: h.Sig.CategoryLabel,
                ruleId: h.Sig.Id,
                ext: h.Ext,
                classification: FileClassification.Suspicious,
                classificationReason: $"Matched '{h.Sig.Name}' ({h.MatchedAlias})."));
        }

        foreach (var b in behaviors)
        {
            if (!ConcreteAnomalyRuleIds.Contains(b.Id)) continue;
            if (b.Severity is not ("critical" or "high" or "medium")) continue;
            if (!CanItemBeMarkedSuspicious(b.Item)) continue;
            var key = $"{b.Title}::{b.Index}";
            if (!seenTier1.Add(key)) continue;

            var meta = BehaviorMeta.TryGetValue(b.Id, out var bm)
                ? bm
                : (b.Description, "Inspect path, publisher, and timestamp.");
            suspiciousFindings.Add(BuildFindingItem(
                kind: "behavior",
                severity: b.Severity,
                title: b.Title,
                whyDangerous: meta.Item1,
                actionHint: meta.Item2,
                detailNote: b.Description,
                detectionMethod: "Behavioral Windows telemetry rule",
                verifySteps: meta.Item2,
                item: b.Item,
                index: b.Index,
                category: null,
                subcategory: null,
                ruleId: b.Id,
                ext: ExtractFileExtension(b.Item),
                classification: FileClassification.Suspicious,
                classificationReason: b.Description));
        }

        static int SevRank(string sev) => sev.ToLowerInvariant() switch
        {
            "critical" => 0,
            "high" => 1,
            "medium" => 2,
            "low" => 3,
            _ => 9
        };

        suspiciousFindings.Sort((a, b) => SevRank(a.Severity).CompareTo(SevRank(b.Severity)));
        dualUseTools.Sort((a, b) => SevRank(a.Severity).CompareTo(SevRank(b.Severity)));

        var suspiciousByIndex = suspiciousFindings.GroupBy(f => f.EvidenceIndex).ToDictionary(g => g.Key, g => g.ToArray());
        var utilityByIndex = dualUseTools.GroupBy(t => t.EvidenceIndex).ToDictionary(g => g.Key, g => g.ToArray());
        var sigHitsByIndex = sigHits.GroupBy(h => h.Index).ToDictionary(g => g.Key, g => g.ToArray());
        var behByIndex = behaviors.GroupBy(b => b.Index).ToDictionary(g => g.Key, g => g.ToArray());

        var thirdPartyGroups = new Dictionary<string, (
            string Key, string DisplayName, string? Ext, HashSet<string> Sources, string BestPath,
            string? Sig, long? RunCount, DateTimeOffset? LastObservedAt, int Count, List<int> Indexes,
            FileClassification Cls, string ClsReason, string Publisher, string Sha256, string Provenance, string SourceTitle)>(StringComparer.Ordinal);

        var filteredSystemNoiseCount = 0;
        var windowsOsCount = 0;
        var trustedThirdPartyCount = 0;
        var unsignedSoftwareCount = 0;
        var systemUtilityCount = 0;
        var suspiciousCount = 0;

        var allRows = new List<EvidenceRow>(evidence.Length);
        var extSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (var i = 0; i < evidence.Length; i++)
        {
            var item = evidence[i];
            var ext = ExtractFileExtension(item);
            if (ext is not null) extSet.Add(ext);

            var isOs = isOsFlag[i];
            if (isOs) filteredSystemNoiseCount++;

            var (cls, clsReason) = ClassifyEvidenceItem(
                item, isOs, isAllowlistedFlag[i],
                suspiciousByIndex.GetValueOrDefault(i),
                utilityByIndex.GetValueOrDefault(i));

            switch (cls)
            {
                case FileClassification.WindowsOS: windowsOsCount++; break;
                case FileClassification.TrustedThirdParty: trustedThirdPartyCount++; break;
                case FileClassification.UnsignedSoftware: unsignedSoftwareCount++; break;
                case FileClassification.SystemUtility: systemUtilityCount++; break;
                case FileClassification.Suspicious: suspiciousCount++; break;
            }

            var isSmart = cls == FileClassification.Suspicious;
            var publisher = ResolvePublisher(item, cls);
            var sigStatus = SignatureLabel(item.Signature);
            var fullPath = item.FullPath ?? item.Name ?? string.Empty;
            var sha256 = item.Sha256 ?? string.Empty;
            var provenance = ProvenanceLabel(item);
            var sourceTitle = EvidenceAnalysis.TitleFor(item.Source);

            // Exclude Verified Windows OS, suspicious anomalies, and raw non-app telemetry from general 3rd-Party Software.
            if (IsRealThirdPartySoftwareRecord(item, isOs, cls, ext))
            {
                var (key, displayName) = NormalizeThirdPartyAppKey(item);
                if (!thirdPartyGroups.TryGetValue(key, out var grp))
                {
                    grp = (key, displayName, ext, new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                        item.FullPath ?? "", item.Signature, item.RunCount, item.ObservedAt, 0, [],
                        cls, clsReason, publisher, sha256, provenance, sourceTitle);
                }
                else
                {
                    displayName = PickBetterDisplayName(grp.DisplayName, displayName);
                    var bestPath = PickBetterPath(grp.BestPath, item.FullPath ?? "");
                    var worseSig = PickWorseSignature(grp.Sig, item.Signature);
                    var mergedCls = MergeGroupClassification(grp.Cls, cls);
                    grp = (
                        grp.Key,
                        displayName,
                        grp.Ext ?? ext,
                        grp.Sources,
                        bestPath,
                        worseSig,
                        MergeRunCount(grp.RunCount, item.RunCount),
                        MergeLatestDate(grp.LastObservedAt, item.ObservedAt),
                        grp.Count,
                        grp.Indexes,
                        mergedCls,
                        mergedCls == cls ? clsReason : grp.ClsReason,
                        string.IsNullOrEmpty(grp.Publisher) || grp.Publisher == "—" ? publisher : grp.Publisher,
                        string.IsNullOrEmpty(grp.Sha256) ? sha256 : grp.Sha256,
                        grp.Provenance,
                        grp.SourceTitle);
                }
                if (!string.IsNullOrEmpty(item.Source)) grp.Sources.Add(item.Source);
                grp = grp with { Count = grp.Count + 1 };
                grp.Indexes.Add(i);
                thirdPartyGroups[key] = grp;
            }

            var priority = ClassifyPriority(
                cls, isAllowlistedFlag[i], item, ext,
                sigHitsByIndex.GetValueOrDefault(i),
                utilityByIndex.GetValueOrDefault(i),
                behByIndex.GetValueOrDefault(i));

            var rowTitle = item.Name ?? ValueLabel(item.Value);
            if (item.Source == "windows-usb-history")
            {
                var parsed = UsbForensics.ParseVidPid($"{item.Name} {item.FullPath}");
                if (parsed is not null)
                    rowTitle = item.Name is not null ? $"{parsed.Vendor} · {item.Name}" : parsed.Vendor;
            }
            var desc = ValueLabel(item.Value) + (!string.IsNullOrWhiteSpace(item.FullPath) ? $" · {item.FullPath}" : "");

            allRows.Add(new(
                i,
                item,
                item.Source,
                sourceTitle,
                rowTitle,
                ValueLabel(item.Value),
                desc,
                ext,
                sigStatus,
                provenance,
                isOs,
                isSmart,
                priority,
                cls,
                ClassificationLabel(cls),
                clsReason,
                publisher,
                sigStatus,
                fullPath,
                sha256,
                provenance,
                item.ObservedAt,
                sourceTitle));
        }

        var otherThirdPartyApps = thirdPartyGroups.Values
            .Select(g => new ThirdPartyAppGroup(
                g.Key, g.DisplayName, g.Ext, [.. g.Sources], g.BestPath,
                g.Sig, g.RunCount, g.LastObservedAt, g.Count, g.Indexes,
                g.Cls, ClassificationLabel(g.Cls), g.ClsReason, g.Publisher,
                SignatureLabel(g.Sig), g.BestPath, g.Sha256, g.Provenance, g.LastObservedAt, g.SourceTitle))
            .OrderBy(a => a.Classification == FileClassification.SystemUtility ? 0 : a.Classification == FileClassification.UnsignedSoftware ? 1 : 2)
            .ThenByDescending(a => a.Count)
            .ThenBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var sigPoints = sigHits.Sum(h => h.Points);
        var behPoints = behaviors.Sum(b => b.Points);
        var score = suspiciousFindings.Count == 0
            ? 0
            : Math.Min(100, sigPoints + behPoints);
        if (suspiciousFindings.Count > 0 && score == 0)
            score = Math.Min(100, suspiciousFindings.Count * 25);

        var (verdictKey, verdictLabel, verdictSummary) = suspiciousFindings.Count switch
        {
            0 => ("clean", "Clean", $"Assessed {evidence.Length} telemetry items across {ForensicIntelDb.AllSignatures.Count} signatures; no suspicious anomalies detected."),
            <= 2 => ("review", "Review Recommended", $"{suspiciousFindings.Count} {(suspiciousFindings.Count == 1 ? "item warrants" : "items warrant")} inspection; context and publisher determine actual risk."),
            _ => ("action", "Action Needed", $"{suspiciousFindings.Count} corroborated anomalies detected requiring inspection.")
        };

        var lines = new List<string>
        {
            "FOSHEPTIC Windows System Scan & Classification Report",
            $"Timestamp: {report.FinishedAt.ToLocalTime():yyyy-MM-dd HH:mm:ss} | Items: {evidence.Length} ({windowsOsCount} Verified Windows OS, {trustedThirdPartyCount} Trusted 3rd-Party, {unsignedSoftwareCount} Unsigned, {systemUtilityCount} System Utilities, {suspiciousCount} Suspicious)",
            $"Risk Score: {score}/100 | Verdict: {verdictLabel}",
            $"Summary: {verdictSummary}",
            "",
            $"--- SUSPICIOUS / ANOMALOUS FINDINGS ({suspiciousFindings.Count}) ---"
        };
        if (suspiciousFindings.Count > 0)
            lines.AddRange(suspiciousFindings.Select(d => $"[{d.Severity.ToUpperInvariant()}] {d.Title}{(string.IsNullOrEmpty(d.Path) ? "" : " -> " + d.Path)} [{d.SourceLabel}]"));
        else
            lines.Add("None");

        lines.Add("");
        lines.Add($"--- SYSTEM & ADMIN UTILITIES ({dualUseTools.Count}) ---");
        if (dualUseTools.Count > 0)
            lines.AddRange(dualUseTools.Select(t => $"[{t.Severity.ToUpperInvariant()}] {t.Title} ({t.Subcategory}){(string.IsNullOrEmpty(t.Path) ? "" : " -> " + t.Path)} [{t.SourceLabel}]"));
        else
            lines.Add("None");

        var sortedExts = extSet.OrderBy(e => e, StringComparer.OrdinalIgnoreCase).ToList();

        return new(
            score,
            verdictKey,
            verdictLabel,
            verdictSummary,
            suspiciousFindings,
            dualUseTools,
            otherThirdPartyApps,
            allRows,
            sortedExts,
            filteredSystemNoiseCount,
            windowsOsCount,
            trustedThirdPartyCount,
            unsignedSoftwareCount,
            systemUtilityCount,
            suspiciousCount,
            string.Join(Environment.NewLine, lines));
    }

    private static TriageFindingItem BuildFindingItem(
        string kind,
        string severity,
        string title,
        string whyDangerous,
        string actionHint,
        string detailNote,
        string detectionMethod,
        string verifySteps,
        Evidence item,
        int index,
        string? category,
        string? subcategory,
        string? ruleId,
        string? ext,
        FileClassification classification,
        string classificationReason)
    {
        var sourceTitle = EvidenceAnalysis.TitleFor(item.Source);
        return new(
            kind,
            severity,
            title,
            whyDangerous,
            actionHint,
            detailNote,
            detectionMethod,
            verifySteps,
            item.FullPath ?? item.Name ?? string.Empty,
            item.ObservedAt,
            item.Source,
            sourceTitle,
            index,
            category,
            subcategory,
            ruleId,
            item,
            ext,
            classification,
            ClassificationLabel(classification),
            classificationReason,
            ResolvePublisher(item, classification),
            SignatureLabel(item.Signature),
            item.FullPath ?? item.Name ?? string.Empty,
            item.Sha256 ?? string.Empty,
            ProvenanceLabel(item),
            sourceTitle);
    }

    private static (FileClassification Classification, string Reason) ClassifyEvidenceItem(
        Evidence item,
        bool isOs,
        bool isAllowlisted,
        TriageFindingItem[]? suspiciousHits,
        TriageFindingItem[]? utilityHits)
    {
        var cleanPath = NormalizeEvidencePath(item.FullPath);
        var friendly = FileTrust.FormatFriendlyIdentity(cleanPath, item.Signature == "trusted-offline" ? item.RelatedName : null, item.Name);
        var idPrefix = !string.IsNullOrWhiteSpace(friendly) ? $"{friendly} — " : string.Empty;

        if (isOs)
        {
            if (utilityHits is { Length: > 0 } && !FileTrust.IsMicrosoftSigner(item.RelatedName))
            {
                return (FileClassification.SystemUtility, $"{idPrefix}System or hardware utility ({utilityHits[0].Title}) — usually safe to keep.");
            }
            var signer = FileTrust.IsMicrosoftSigner(item.RelatedName) ? item.RelatedName : "Microsoft Windows";
            return (FileClassification.WindowsOS, $"{idPrefix}Safe Windows operating system file ({signer}). Do not delete.");
        }

        if (isAllowlisted)
        {
            return item.Signature == "trusted-offline"
                ? (FileClassification.TrustedThirdParty, $"{idPrefix}Verified application ({ResolvePublisher(item, FileClassification.TrustedThirdParty)}) — kept by your allowlist.")
                : (FileClassification.UnsignedSoftware, $"{idPrefix}Allowed by your local allowlist rule.");
        }

        if (suspiciousHits is { Length: > 0 })
        {
            return (FileClassification.Suspicious, $"{idPrefix}{suspiciousHits[0].WhyDangerous}");
        }

        if (utilityHits is { Length: > 0 })
        {
            return (FileClassification.SystemUtility, $"{idPrefix}System or hardware utility ({utilityHits[0].Title}) — usually safe to keep.");
        }

        if (item.Signature == "trusted-offline")
        {
            var pub = ResolvePublisher(item, FileClassification.TrustedThirdParty);
            return (FileClassification.TrustedThirdParty, $"{idPrefix}Safe verified application signed by {pub}.");
        }

        if (FileTrust.IsStandardSoftwareDirectoryPath(cleanPath))
        {
            return (FileClassification.UnsignedSoftware, $"{idPrefix}Unverified file inside a standard application folder — not necessarily dangerous; only delete if you don't recognize it.");
        }

        return (FileClassification.UnsignedSoftware, item.Signature switch
        {
            "unsigned" => $"{idPrefix}Unverified user file — not necessarily dangerous; only delete if you don't recognize it.",
            "untrusted-offline" => $"{idPrefix}Signature chain could not be verified offline; only delete if you don't recognize it.",
            _ => $"{idPrefix}Informational item with no tamper indicators detected."
        });
    }

    private static string ResolvePublisher(Evidence item, FileClassification cls)
    {
        if (cls == FileClassification.WindowsOS)
            return FileTrust.IsMicrosoftSigner(item.RelatedName) ? item.RelatedName! : "Microsoft Corporation";
        if (item.Signature == "trusted-offline" && !string.IsNullOrWhiteSpace(item.RelatedName))
            return item.RelatedName!;

        var cleanPath = NormalizeEvidencePath(item.FullPath);
        if (!string.IsNullOrWhiteSpace(cleanPath))
        {
            var (company, product, _) = FileTrust.TryReadProductMetadata(cleanPath);
            if (!string.IsNullOrWhiteSpace(company))
                return company!;
            if (!string.IsNullOrWhiteSpace(product))
                return product!;
        }

        return item.Signature switch
        {
            "unsigned" => "Unverified Publisher",
            "digest-mismatch" => "Broken / Modified Signature",
            "untrusted-offline" => item.RelatedName ?? "Unverified Chain",
            _ => item.RelatedName ?? "—"
        };
    }

    private static FileClassification MergeGroupClassification(FileClassification a, FileClassification b)
    {
        if (a == FileClassification.SystemUtility || b == FileClassification.SystemUtility)
            return FileClassification.SystemUtility;
        if (a == FileClassification.UnsignedSoftware || b == FileClassification.UnsignedSoftware)
            return FileClassification.UnsignedSoftware;
        return a;
    }

    internal static IReadOnlyList<EvidenceRow> FilterRows(
        SmartTriageResult triage,
        string? sourceFilter = null,
        string? extensionFilter = null,
        string? searchQuery = null,
        bool fuzzy = true,
        bool hideOsNoise = false,
        bool deduplicate = false,
        bool onlyWithPath = false)
    {
        IEnumerable<EvidenceRow> pool = triage.AllRows;
        if (!string.IsNullOrWhiteSpace(sourceFilter) && !string.Equals(sourceFilter, "ALL", StringComparison.OrdinalIgnoreCase))
            pool = pool.Where(r => string.Equals(r.SourceId, sourceFilter, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(extensionFilter) && !string.Equals(extensionFilter, "ALL", StringComparison.OrdinalIgnoreCase))
            pool = pool.Where(r => string.Equals(r.Extension, extensionFilter, StringComparison.OrdinalIgnoreCase));
        if (hideOsNoise)
            pool = pool.Where(r => !r.IsOsNoise);
        if (onlyWithPath)
            pool = pool.Where(r => !string.IsNullOrWhiteSpace(r.Item.FullPath));

        if (!string.IsNullOrWhiteSpace(searchQuery))
        {
            var matched = new List<(EvidenceRow Row, int Score)>();
            foreach (var r in pool)
            {
                var blob = string.Join(' ',
                    r.Title, r.Description, r.SourceId, r.SourceLabel,
                    r.ClassificationLabel, r.ClassificationReason, r.Publisher,
                    r.Item.Value, r.ValueLabel, r.Item.RelatedName,
                    r.Item.LocationClass, r.ProvenanceLabel, r.SignatureLabel,
                    r.Extension, r.Item.Sha256);
                var m = FuzzyMatch(blob, searchQuery, fuzzy);
                if (m is not null) matched.Add((r, m.Score));
            }
            pool = matched.OrderByDescending(x => x.Score).Select(x => x.Row);
        }

        if (!deduplicate)
            return [.. pool];

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var deduped = new List<EvidenceRow>();
        foreach (var r in pool)
        {
            var (key, _) = NormalizeThirdPartyAppKey(r.Item);
            var bucket = $"{key}|{r.Item.FullPath ?? ""}";
            if (seen.Add(bucket)) deduped.Add(r);
        }
        return deduped;
    }

    internal static IReadOnlyList<TriageFindingItem> FilterFindings(
        IReadOnlyList<TriageFindingItem> items,
        string? extensionFilter = null,
        string? searchQuery = null,
        bool fuzzy = true,
        bool hideOsNoise = false,
        bool deduplicate = false,
        bool onlyWithPath = false)
    {
        IEnumerable<TriageFindingItem> pool = items;
        if (!string.IsNullOrWhiteSpace(extensionFilter) && !string.Equals(extensionFilter, "ALL", StringComparison.OrdinalIgnoreCase))
            pool = pool.Where(f => string.Equals(f.Extension, extensionFilter, StringComparison.OrdinalIgnoreCase));
        if (hideOsNoise)
            pool = pool.Where(f => !IsWindowsSystemNoise(f.Item));
        if (onlyWithPath)
            pool = pool.Where(f => !string.IsNullOrWhiteSpace(f.Path));

        if (!string.IsNullOrWhiteSpace(searchQuery))
        {
            var matched = new List<(TriageFindingItem Item, int Score)>();
            foreach (var f in pool)
            {
                var blob = string.Join(' ',
                    f.Title, f.WhyDangerous, f.ActionHint, f.DetailNote,
                    f.ClassificationLabel, f.ClassificationReason, f.Publisher,
                    f.Path, f.SourceId, f.SourceLabel, f.Subcategory, f.Extension);
                var m = FuzzyMatch(blob, searchQuery, fuzzy);
                if (m is not null) matched.Add((f, m.Score));
            }
            pool = matched.OrderByDescending(x => x.Score).Select(x => x.Item);
        }

        if (!deduplicate)
            return [.. pool];

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var deduped = new List<TriageFindingItem>();
        foreach (var f in pool)
        {
            var key = $"{f.Title}|{f.Path}";
            if (seen.Add(key)) deduped.Add(f);
        }
        return deduped;
    }

    private static MatchContext PrepareMatchContext(Evidence item)
    {
        var nameRaw = (item.Name ?? string.Empty).Trim().ToLowerInvariant();
        var pathRaw = (item.FullPath ?? string.Empty).Trim().ToLowerInvariant();
        var relRaw = (item.RelatedName ?? string.Empty).Trim().ToLowerInvariant();
        var stem = TrailingExtRegex().Replace(nameRaw, string.Empty);
        var sep = pathRaw.LastIndexOfAny(['\\', '/']);
        var pathFile = sep >= 0 ? pathRaw[(sep + 1)..] : pathRaw;
        var combined = string.Join(' ', new[] { nameRaw, relRaw, pathRaw }.Where(s => s.Length > 0));
        var tokens = TokenSplitRegex().Split(combined).Where(s => s.Length > 0).ToArray();
        return new(nameRaw, pathRaw, relRaw, stem, pathFile, tokens, new HashSet<string>(tokens, StringComparer.OrdinalIgnoreCase));
    }

    private static string? MatchAliasesWithContext(string[] aliases, Evidence item, MatchContext ctx)
    {
        foreach (var rawAlias in aliases)
        {
            var alias = rawAlias.ToLowerInvariant();
            if (alias.StartsWith('.'))
            {
                if (ctx.NameRaw.EndsWith(alias, StringComparison.Ordinal) || ctx.PathFile.EndsWith(alias, StringComparison.Ordinal))
                    return rawAlias;
                continue;
            }
            if (alias.Contains(' ', StringComparison.Ordinal))
            {
                if (ctx.PathRaw.Contains(alias, StringComparison.Ordinal) || ctx.NameRaw.Contains(alias, StringComparison.Ordinal))
                    return rawAlias;
                continue;
            }
            if (alias.Contains('.', StringComparison.Ordinal))
            {
                if (ctx.NameRaw == alias || ctx.PathFile == alias || ctx.RelRaw == alias)
                    return rawAlias;
                var boundaryRe = AliasBoundaryRegexCache.GetOrAdd(alias, a =>
                    new Regex($@"(^|[\\/\s""]){Regex.Escape(a)}($|[\\/\s"".])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant));
                if (boundaryRe.IsMatch(ctx.PathRaw) || boundaryRe.IsMatch(ctx.RelRaw))
                    return rawAlias;
                continue;
            }
            if (alias.Length <= 4)
            {
                if (ctx.Stem == alias || ctx.NameRaw == alias || ctx.TokenSet.Contains(alias))
                    return rawAlias;
                continue;
            }
            if (ctx.NameRaw.Contains(alias, StringComparison.Ordinal) ||
                ctx.RelRaw.Contains(alias, StringComparison.Ordinal) ||
                ctx.TokenSet.Contains(alias) ||
                ctx.PathFile.Contains(alias, StringComparison.Ordinal))
                return rawAlias;
            if (item.Source == "powershell-metadata" && ctx.PathRaw.Contains(alias, StringComparison.Ordinal))
                return rawAlias;
        }
        return null;
    }

    private static string? MatchSignatureWithContext(IntelSignature sig, Evidence item, MatchContext ctx)
    {
        if (sig.SystemDll && FileTrust.IsWindowsSystemDirectoryPath(item.FullPath))
            return null;
        if (sig.SystemDll && item.Signature == "trusted-offline")
            return null;
        if (sig.SystemDll && !EvidenceAnalysis.IsUserFileSource(item.Source) &&
            !EvidenceAnalysis.IsProcessSource(item.Source) &&
            item.Source is not ("download-history" or "windows-usn" or "windows-autoruns"))
        {
            var p = ctx.PathRaw;
            if (string.IsNullOrEmpty(p) ||
                (!p.Contains("downloads", StringComparison.Ordinal) &&
                 !p.Contains("temp", StringComparison.Ordinal) &&
                 !p.Contains("desktop", StringComparison.Ordinal) &&
                 !p.Contains("appdata", StringComparison.Ordinal)))
                return null;
        }
        return MatchAliasesWithContext(sig.Aliases, item, ctx);
    }

    private static string? MatchDualUseWithContext(DualUseToolEntry tool, Evidence item, MatchContext ctx)
    {
        var matched = MatchAliasesWithContext(tool.Aliases, item, ctx);
        if (matched is null) return null;
        if (tool.ContextualArchive && !IsContextualArchiveContext(item, ctx)) return null;
        return matched;
    }

    private static bool IsContextualArchiveContext(Evidence item, MatchContext ctx)
    {
        var normPath = ctx.PathRaw.Replace('/', '\\');
        var isGenuineUsb = item.Source == "usb-file-activity" && UsbForensics.IsVerifiedUsbActivityItem(item);
        var isSuspiciousLocation = isGenuineUsb
            || item.Source == "download-history"
            || item.Provenance is "windows-temp-folder" or "windows-downloads-folder"
            || DriveEZRegex().IsMatch((item.LocationClass ?? "").Trim())
            || NonPrimaryDriveEtoZRegex().IsMatch(normPath)
            || SuspiciousArchiveDirRegex().IsMatch(normPath);
        if (isSuspiciousLocation) return true;
        return ArchiveExtHintRegex().IsMatch($"{ctx.NameRaw} {ctx.PathRaw} {ctx.RelRaw}");
    }

    private static string NormalizeBinaryBasename(Evidence item, MatchContext ctx)
    {
        var candidate = !string.IsNullOrEmpty(ctx.PathFile) ? ctx.PathFile : ctx.NameRaw;
        if (string.IsNullOrEmpty(candidate) && !string.IsNullOrEmpty(item.Name))
            candidate = item.Name.Trim().ToLowerInvariant();
        var sep = candidate.LastIndexOfAny(['\\', '/']);
        if (sep >= 0) candidate = candidate[(sep + 1)..];
        candidate = PrefetchHashSuffixRegex().Replace(candidate, string.Empty);
        if (candidate.EndsWith(".pf", StringComparison.OrdinalIgnoreCase)) candidate = candidate[..^3];
        return candidate.Trim();
    }

    private static string NormalizePathForOsCheck(string? rawPath) =>
        FileTrust.NormalizeDevicePath(rawPath);

    private static bool IsRealThirdPartySoftwareRecord(Evidence item, bool isOs, FileClassification cls, string? ext)
    {
        if (isOs || cls is FileClassification.WindowsOS or FileClassification.Suspicious)
            return false;

        var isThirdPartySource = ThirdPartyAppSources.Contains(item.Source)
            || EvidenceAnalysis.IsProcessSource(item.Source)
            || EvidenceAnalysis.IsUserFileSource(item.Source)
            || EvidenceAnalysis.IsPrefetchSource(item.Source)
            || item.Provenance is "windows-pca-launch" or "windows-radar-heap" or "windows-muicache-registry" or "windows-feature-appswitched";
        if (!isThirdPartySource)
            return false;

        // Exclude non-software diagnostic telemetry or OS device paths.
        if (item.Value is "hash_budget" or "access_or_io" or "dns-watchlisted-domain" or "dps-memory-trace"
            or "streamproof-overlay" or "usb-device" or "defender-exclusion" or "private-rwx-memory"
            or "kernel-service-installed" or "security-log-cleared" or "system-log-cleared")
        {
            return false;
        }

        var normPath = FileTrust.NormalizeDevicePath(item.FullPath);
        if (normPath.Length > 0 &&
            (FileTrust.IsWindowsSystemDirectoryPath(normPath) || normPath.StartsWith(@"\windows\", StringComparison.Ordinal) || normPath.Contains(@"\windows\", StringComparison.Ordinal)))
        {
            return false;
        }

        var hasSoftwareExt = ext is ".exe" or ".dll" or ".sys" or ".msi" or ".msix" or ".bat" or ".cmd" or ".ps1" or ".vbs" or ".asi" or ".com" or ".scr" or ".lnk";
        if (hasSoftwareExt)
            return true;

        var hasAppValue = item.Value is "process" or "module" or "executable" or "executable-download" or "plugin-download"
            or "gui-launch" or "application-file" or "execution-summary" or "execution-record" or "autorun-entry";
        if (!hasAppValue)
            return false;

        var rawCandidate = item.FullPath ?? item.Name ?? string.Empty;
        if (string.IsNullOrWhiteSpace(rawCandidate))
            return false;

        var trimmed = rawCandidate.Trim();
        if (GuidBracePrefixRegex().IsMatch(trimmed) && !trimmed.Contains('\\'))
            return false;
        if (trimmed.StartsWith("HKLM", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("HKCU", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("HKEY_", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    private static IReadOnlyList<AllowlistRule> LoadAllowlistRulesSafe()
    {
        try { return new LocalAllowlistStore().LoadRules(); }
        catch { return []; }
    }

    private static bool IsItemAllowlisted(Evidence item, IReadOnlyList<AllowlistRule> rules)
    {
        if (rules.Count == 0) return false;
        var normHash = (item.Sha256 ?? string.Empty).Trim().ToUpperInvariant();
        var normSigner = (item.Signature == "trusted-offline" ? item.RelatedName ?? string.Empty : string.Empty).Trim();
        var normPath = NormalizeEvidencePath(item.FullPath).Replace('/', '\\');

        foreach (var rule in rules)
        {
            switch (rule.Kind)
            {
                case AllowlistRuleKind.Sha256:
                    if (!string.IsNullOrEmpty(normHash) &&
                        string.Equals(normHash, rule.Value.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                    break;

                case AllowlistRuleKind.Signer:
                    if (!string.IsNullOrEmpty(normSigner) &&
                        string.Equals(normSigner, rule.Value.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                    break;

                case AllowlistRuleKind.PathPrefix:
                    var prefix = rule.Value.Trim().Replace('/', '\\').TrimEnd('\\');
                    if (!string.IsNullOrEmpty(normPath) && !string.IsNullOrEmpty(prefix) &&
                        (string.Equals(normPath.TrimEnd('\\'), prefix, StringComparison.OrdinalIgnoreCase) ||
                         normPath.StartsWith(prefix + @"\", StringComparison.OrdinalIgnoreCase)))
                    {
                        return true;
                    }
                    break;
            }
        }

        return false;
    }

    private static (string Key, string DisplayName) NormalizeThirdPartyAppKey(Evidence item)
    {
        static string CleanFromRaw(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
            var trimmed = raw.Trim();
            var sep = trimmed.LastIndexOfAny(['\\', '/']);
            var baseName = sep >= 0 ? trimmed[(sep + 1)..] : trimmed;
            baseName = PrefetchHashSuffixRegex().Replace(baseName, string.Empty);
            if (baseName.EndsWith(".pf", StringComparison.OrdinalIgnoreCase)) baseName = baseName[..^3];
            return baseName.Trim();
        }

        var fromName = CleanFromRaw(item.Name);
        var fromPath = CleanFromRaw(item.FullPath);
        var display = !string.IsNullOrEmpty(fromName)
            ? fromName
            : (!string.IsNullOrEmpty(fromPath) ? fromPath : EvidenceAnalysis.TitleFor(item.Source));

        if (!string.IsNullOrEmpty(fromPath) &&
            (string.IsNullOrEmpty(fromName) ||
             (!TrailingExtRegex().IsMatch(fromName) && TrailingExtRegex().IsMatch(fromPath)) ||
             GuidBracePrefixRegex().IsMatch(fromName)))
        {
            display = fromPath;
        }
        return (display.ToLowerInvariant(), display);
    }

    private static string ClassifyPriority(
        FileClassification cls,
        bool isAllowlisted,
        Evidence item,
        string? ext,
        SigHit[]? sigHits,
        TriageFindingItem[]? utilityHits,
        BehaviorHit[]? behHits)
    {
        if (cls == FileClassification.WindowsOS) return "P4";
        if (isAllowlisted) return cls == FileClassification.TrustedThirdParty ? "P4" : "P3";
        if (cls == FileClassification.SystemUtility) return "P2";

        var hasCriticalSig = sigHits?.Any(h =>
            !ForensicIntelDb.DualUseById.ContainsKey(h.Sig.Id) && h.Sig.Severity is "critical" or "high") == true;
        var hasCriticalBeh = behHits?.Any(b => CriticalGuideBehaviors.Contains(b.Id)) == true;
        if (cls == FileClassification.Suspicious || hasCriticalSig || hasCriticalBeh ||
            (cls != FileClassification.TrustedThirdParty && item.Value is not null && CriticalGuideValues.Contains(item.Value)))
            return "P1";

        if ((utilityHits?.Length ?? 0) > 0 ||
            item.Signature is "untrusted-offline" or "digest-mismatch" ||
            item.Source == "usb-file-activity")
            return "P2";

        if (cls == FileClassification.UnsignedSoftware || ext is ".zip" or ".rar" or ".7z" or ".bat" or ".ps1" or ".cmd" or ".vbs" or ".sys")
            return "P3";

        return "P4";
    }

    private static string PickBetterDisplayName(string prev, string next)
    {
        if (string.IsNullOrEmpty(prev)) return next;
        if (prev == prev.ToUpperInvariant() && next != next.ToUpperInvariant()) return next;
        return prev;
    }

    private static string PickBetterPath(string prev, string next)
    {
        if (string.IsNullOrEmpty(next)) return prev;
        if (string.IsNullOrEmpty(prev)) return next;
        var prevDrive = DriveLetterStartRegex().IsMatch(prev);
        var nextDrive = DriveLetterStartRegex().IsMatch(next);
        if (!prevDrive && nextDrive) return next;
        if (prevDrive == nextDrive && next.Length > prev.Length) return next;
        return prev;
    }

    private static string? PickWorseSignature(string? prev, string? next)
    {
        static int Rank(string? s) => s switch
        {
            "digest-mismatch" => 5,
            "untrusted-offline" => 4,
            "unsigned" => 3,
            "trusted-offline" => 2,
            "unavailable" => 1,
            _ => 0
        };
        return Rank(next) > Rank(prev) ? next : prev;
    }

    private static long? MergeRunCount(long? prev, long? next) =>
        prev is null ? next : (next is null ? prev : Math.Max(prev.Value, next.Value));

    private sealed class BinaryCorroborationFlags
    {
        internal bool HasPackedOrEntropy;
        internal bool HasRiskyPeImports;
        internal bool HasTamperOrHeuristic;
    }

    internal static string NormalizeEvidencePath(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath)) return string.Empty;
        var clean = rawPath.Trim();
        if (clean.StartsWith("[unsigned] ", StringComparison.OrdinalIgnoreCase))
            clean = clean["[unsigned] ".Length..].Trim();
        else if (clean.StartsWith("[untrusted] ", StringComparison.OrdinalIgnoreCase))
            clean = clean["[untrusted] ".Length..].Trim();
        if (clean.StartsWith(@"\??\", StringComparison.Ordinal))
            clean = clean[4..].Trim();
        return clean;
    }

    internal static bool IsTrustedSignedThirdPartyWithoutTamper(Evidence item) =>
        item.Signature == "trusted-offline" &&
        FileTrust.IsTrustedThirdPartySigner(item.RelatedName) &&
        item.Value is not "vulnerable-driver-trace" and not "signed-binary-patched" and not "dll-hijack-proxy" and not "unbacked-exec-memory";

    /// <summary>
    /// Enforces that signed files and standard software directories cannot become Suspicious without broken signatures or unbacked reflective memory.
    /// </summary>
    internal static bool CanItemBeMarkedSuspicious(Evidence item)
    {
        if (item.Signature == "digest-mismatch" ||
            item.Value is "signed-binary-patched" or "unbacked-exec-memory" or "unsigned-kernel-driver")
        {
            return true;
        }

        var cleanPath = NormalizeEvidencePath(item.FullPath);
        if (item.Value == "vulnerable-driver-trace")
        {
            if (KernelDriverAuditor.IsSignedOemHardwareMonitorDriver(item.Name, item.Signature, cleanPath))
                return false;
            if (item.Signature == "trusted-offline" && !FileTrust.IsHighRiskStagingPath(cleanPath))
                return false;
            return true;
        }

        if (item.Signature == "trusted-offline")
            return false;

        if (FileTrust.IsWindowsSystemDirectoryPath(cleanPath) ||
            FileTrust.IsStandardSoftwareDirectoryPath(cleanPath))
        {
            return false;
        }

        return true;
    }

    internal static bool IsActionableForeignModule(Evidence item)
    {
        if (item.Signature == "digest-mismatch") return true;
        if (item.Signature == "trusted-offline") return false;

        var cleanPath = NormalizeEvidencePath(item.FullPath);
        if (FileHeuristics.IsKnownThreatName(item.Name) || FileHeuristics.IsKnownThreatName(cleanPath))
            return true;
        if (FileTrust.IsStandardSoftwareDirectoryPath(cleanPath))
            return false;

        return FileTrust.IsHighRiskStagingPath(cleanPath);
    }

    internal static bool IsActionableKernelServiceInstall(Evidence item)
    {
        if (item.Signature is "digest-mismatch" or "unsigned" or "untrusted-offline")
            return true;
        if (item.Signature == "trusted-offline" &&
            !FileHeuristics.IsKnownThreatName(item.Name) &&
            !FileHeuristics.IsKnownThreatName(item.FullPath))
            return false;

        var cleanPath = NormalizeEvidencePath(item.FullPath);
        if (FileHeuristics.IsKnownThreatName(item.Name) || FileHeuristics.IsKnownThreatName(cleanPath))
            return true;

        var existsOnDisk = !string.IsNullOrWhiteSpace(cleanPath) && System.IO.File.Exists(cleanPath);
        if (FileTrust.IsWindowsSystemDirectoryPath(cleanPath) || FileTrust.IsStandardSoftwareDirectoryPath(cleanPath))
        {
            if (existsOnDisk)
            {
                var (status, _) = FileTrust.CheckDetailed(cleanPath);
                return status is "unsigned" or "digest-mismatch" or "untrusted-offline";
            }
            return false;
        }

        if (existsOnDisk)
        {
            var (status, _) = FileTrust.CheckDetailed(cleanPath);
            if (status == "trusted-offline" && !FileTrust.IsHighRiskStagingPath(cleanPath))
                return false;
            if (status is "unsigned" or "digest-mismatch" or "untrusted-offline")
                return true;
        }

        return FileTrust.IsHighRiskStagingPath(cleanPath) || FileHeuristics.IsSuspiciousUserPath(cleanPath);
    }

    internal static bool IsActionablePrivateRwxMemory(Evidence item)
    {
        if (MemoryAnomalyScanner.IsKnownJitOrRuntimeHost(item.Name, item.RelatedName))
            return false;
        if (item.Signature == "trusted-offline" && FileTrust.IsTrustedThirdPartySigner(item.RelatedName))
            return false;
        if (!string.IsNullOrWhiteSpace(item.RelatedName) && System.IO.File.Exists(item.RelatedName))
        {
            var (status, _) = FileTrust.CheckDetailed(item.RelatedName);
            if (status == "trusted-offline")
                return false;
        }
        return true;
    }

    private static Dictionary<string, BinaryCorroborationFlags> BuildBinaryCorroborationMap(Evidence[] evidence)
    {
        var map = new Dictionary<string, BinaryCorroborationFlags>(StringComparer.OrdinalIgnoreCase);

        void Mark(string? key, Action<BinaryCorroborationFlags> update)
        {
            if (string.IsNullOrWhiteSpace(key)) return;
            if (!map.TryGetValue(key, out var flags))
            {
                flags = new BinaryCorroborationFlags();
                map[key] = flags;
            }
            update(flags);
        }

        foreach (var ev in evidence)
        {
            if (ev.Coverage != "collected") continue;
            var cleanPath = NormalizeEvidencePath(ev.FullPath);
            var nameKey = ev.Name;
            var isTamperOrHeuristic = ev.Value is "binary-heuristic-match" or "signed-binary-patched" or "dll-hijack-proxy" or "unbacked-exec-memory" or "suspicious-process";
            var isPacked = ev.Value == "packed-unsigned-binary";
            var isRiskyPe = ev.Value == "pe-risky-imports";
            if (!isTamperOrHeuristic && !isPacked && !isRiskyPe) continue;

            void Apply(BinaryCorroborationFlags f)
            {
                if (isPacked) f.HasPackedOrEntropy = true;
                if (isRiskyPe) f.HasRiskyPeImports = true;
                if (isTamperOrHeuristic) f.HasTamperOrHeuristic = true;
            }

            Mark(cleanPath, Apply);
            Mark(nameKey, Apply);
        }

        return map;
    }

    private static bool IsHighConfidenceStagingBinaryAnomaly(
        Evidence item,
        Dictionary<string, BinaryCorroborationFlags> corrMap)
    {
        if (item.Signature == "digest-mismatch") return true;
        if (item.Signature == "trusted-offline") return false;

        var cleanPath = NormalizeEvidencePath(item.FullPath);
        if (FileTrust.IsStandardSoftwareDirectoryPath(cleanPath) &&
            !FileHeuristics.IsKnownThreatName(item.Name) &&
            !FileHeuristics.IsKnownThreatName(cleanPath))
        {
            return false;
        }

        var inStaging = FileTrust.IsHighRiskStagingPath(cleanPath);
        if (!inStaging && !FileHeuristics.IsKnownThreatName(item.Name) && !FileHeuristics.IsKnownThreatName(cleanPath))
            return false;

        if (FileHeuristics.IsKnownThreatName(item.Name) || FileHeuristics.IsKnownThreatName(cleanPath))
            return true;

        bool HasCorroboration(BinaryCorroborationFlags? f) =>
            f is not null && ((f.HasPackedOrEntropy && f.HasRiskyPeImports) || f.HasTamperOrHeuristic);

        if (!string.IsNullOrWhiteSpace(cleanPath) && corrMap.TryGetValue(cleanPath, out var pathFlags) && HasCorroboration(pathFlags))
            return true;
        if (!string.IsNullOrWhiteSpace(item.Name) && corrMap.TryGetValue(item.Name, out var nameFlags) && HasCorroboration(nameFlags))
            return true;

        var rel = item.RelatedName ?? string.Empty;
        if (item.Value == "pe-risky-imports" &&
            (rel.Contains("vmp", StringComparison.OrdinalIgnoreCase) ||
             rel.Contains("themida", StringComparison.OrdinalIgnoreCase) ||
             rel.Contains("upx", StringComparison.OrdinalIgnoreCase) ||
             rel.Contains("packed", StringComparison.OrdinalIgnoreCase) ||
             rel.Contains("entropy", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(cleanPath) && System.IO.File.Exists(cleanPath))
        {
            if (item.Value == "packed-unsigned-binary")
            {
                var pe = PeDeepProfiler.AnalyzeFile(cleanPath);
                if (pe.IsValidPe && pe.RiskyImportFlags.Any(f => f.Severity == "high"))
                    return true;
            }
            else if (item.Value == "pe-risky-imports")
            {
                var budget = FileHeuristics.DefaultInspectBytesPerFile;
                var h = FileHeuristics.InspectBinary(cleanPath, ref budget);
                if (h is { IsPackedHighEntropy: true } or { IsHeuristicMatch: true })
                    return true;
            }
        }

        return false;
    }

    private static DateTimeOffset? MergeLatestDate(DateTimeOffset? prev, DateTimeOffset? next) =>
        prev is null ? next : (next is null ? prev : (next.Value > prev.Value ? next : prev));

    [GeneratedRegex(@"(\.[a-z0-9]{1,8})$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ExtensionSuffixRegex();
    [GeneratedRegex(@"^\.\d+$", RegexOptions.CultureInvariant)]
    private static partial Regex DigitsOnlyExtRegex();
    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant)]
    private static partial Regex MultiWhitespaceRegex();
    [GeneratedRegex(@"[^a-z0-9._-]+", RegexOptions.CultureInvariant)]
    private static partial Regex NonWordSepRegex();
    [GeneratedRegex(@"\.[a-z0-9]{1,8}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TrailingExtRegex();
    [GeneratedRegex(@"[\s\\/:;,.()\[\]{}_-]+", RegexOptions.CultureInvariant)]
    private static partial Regex TokenSplitRegex();
    [GeneratedRegex(@"-(?:[0-9a-f]{8})\.pf$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PrefetchHashSuffixRegex();
    [GeneratedRegex(@"^\{[0-9a-f-]+\}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GuidBracePrefixRegex();
    [GeneratedRegex(@"\\(temp|tmp|downloads|indirilenler|\$recycle\.bin)\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SuspiciousArchiveDirRegex();
    [GeneratedRegex(@"\b(consolehost_history\.txt|amcache\.hve|pcaapplaunchdic\.txt)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CriticalForensicFileRegex();
    [GeneratedRegex(@"add-mppreference|-exclusionpath|-exclusionprocess|amsiutils|amsiinitfailed|set-executionpolicy\s+bypass", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PsExclusionAmsiRegex();
    [GeneratedRegex(@"^drive-[e-z]$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DriveEZRegex();
    [GeneratedRegex(@"^[e-z]:\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NonPrimaryDriveEtoZRegex();
    [GeneratedRegex(@"\.(zip|rar|7z)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ArchiveExtHintRegex();
    [GeneratedRegex(@"^[a-z]:\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DriveLetterStartRegex();
}
