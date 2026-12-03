using Fosheptic.Wire;

namespace Fosheptic.Scanner.Analysis;

internal sealed record EvidenceIndicator(string Code, string Severity, string Title, string Description, string Source, int[] EvidenceIndexes);
internal sealed record EvidenceCoverage(string Id, string Title, string Status, int Count, string Explanation);

internal sealed record EvidenceAnalysis(
    string RuleSetVersion,
    string Overall,
    string Title,
    string Summary,
    EvidenceIndicator[] Indicators,
    EvidenceCoverage[] Coverage,
    int AssessedSources,
    int TotalSources)
{
    internal static bool IsProcessSource(string? source) => source == "windows-processes" || (source is not null && source.EndsWith("-processes", StringComparison.Ordinal));
    internal static bool IsUserFileSource(string? source) => source == "user-files" || (source is not null && source.EndsWith("-files", StringComparison.Ordinal));
    internal static bool IsPrefetchSource(string? source) => source == "windows-prefetch" || (source is not null && source.EndsWith("-prefetch", StringComparison.Ordinal));
    internal static bool IsAppEventSource(string? source) => source == "application-events" || (source is not null && source.EndsWith("-events", StringComparison.Ordinal));

    internal static bool IsOfficialWindowsOrMicrosoft(Evidence? item)
    {
        if (item is null) return false;
        if (item.Signature is "digest-mismatch" or "unsigned" or "untrusted-offline")
            return false;
        if (item.Value is "signed-binary-patched" or "dll-hijack-proxy" or "inline-hook-detected" or "unbacked-exec-memory" or "suspicious-process")
            return false;

        var path = item.FullPath ?? string.Empty;
        var hasSysPath = FileTrust.IsWindowsSystemDirectoryPath(path);
        var hasMicrosoftSigner = item.Signature == "trusted-offline" && FileTrust.IsMicrosoftSigner(item.RelatedName);
        return hasMicrosoftSigner || (hasSysPath && item.Signature is "trusted-offline" or null or "unavailable");
    }

    internal static EvidenceAnalysis Create(ScanReport report)
    {
        var advanced = report.ScannerVersion is "0.6.0" or "0.7.0" or "0.8.0" or Scope.Version;
        var extended = advanced && report.Collectors?.Length == Scope.ExtendedCollectors.Count;
        var indicators = new List<EvidenceIndicator>();

        for (var i = 0; i < report.Evidence.Length; i++)
        {
            var e = report.Evidence[i];
            if (IsOfficialWindowsOrMicrosoft(e))
                continue;

            if (IsUserFileSource(e.Source) && e.Coverage == "collected" && e.Signature == "unsigned" &&
                (e.Name?.EndsWith(".asi", StringComparison.OrdinalIgnoreCase) == true ||
                 string.Equals(e.LocationClass, "temporary", StringComparison.OrdinalIgnoreCase)))
            {
                indicators.Add(new("unsigned-binary-review", "notice", "Unsigned user-space binary",
                    $"{e.Name} has no Authenticode signature and resides in {e.LocationClass ?? "user space"}. Unsigned tools are informational unless paired with behavioral anomalies.", e.Source, [i]));
            }
            else if (IsUserFileSource(e.Source) && e.Coverage == "collected" && e.Signature == "untrusted-offline")
            {
                indicators.Add(new("file-trust-review", "review", "Untrusted digital signature chain",
                    $"{e.Name} did not pass offline Authenticode trust verification. Review its publisher and source location.", e.Source, [i]));
            }
            else if (e.Source == "defender-status" && e.Value == "disabled")
            {
                indicators.Add(new("protection-disabled", "notice", "Protection feature reported disabled",
                    $"{e.Name} reported disabled during scan; another security suite may be managing protection.", e.Source, [i]));
            }

            if (!advanced || e.Coverage != "collected") continue;

            if ((IsUserFileSource(e.Source) || e.Source == "windows-autoruns" || IsProcessSource(e.Source)) && e.Signature == "digest-mismatch")
            {
                indicators.Add(new("file-digest-mismatch", "review", "File signature digest mismatch",
                    $"{e.Name}: offline Authenticode verification reported a hash mismatch between the binary on disk and its embedded signature.", e.Source, [i]));
            }

            if (e.Source == "powershell-metadata")
            {
                var signal = PowerShellSignal(e.Value, e.Name);
                if (signal is not null)
                    indicators.Add(new(signal.Value.Code, signal.Value.Severity, signal.Value.Title, signal.Value.Description, e.Source, [i]));
                else if (e.Value == "history-command" && HistorySignal(e.FullPath, e.Name) is { } hist)
                    indicators.Add(new(hist.Code, hist.Severity, hist.Title, hist.Description, e.Source, [i]));
            }

            if (IsAppEventSource(e.Source) && e.Value == "application-crash" && e.RelatedName is { } module)
            {
                var linked = Array.FindIndex(report.Evidence, f => IsUserFileSource(f.Source) && f.Coverage == "collected" &&
                    string.Equals(f.Name, module, StringComparison.OrdinalIgnoreCase) && f.Signature is "unsigned" or "untrusted-offline" or "digest-mismatch");
                if (linked >= 0)
                    indicators.Add(new("crash-module-context", "notice", "Faulting module matched scanned user-space file",
                        $"Crash log {e.Name} referenced module {module}, which also appears among unverified user-space files.", e.Source, [i, linked]));
            }

            if (IsProcessSource(e.Source) && e.Value == "inline-hook-detected")
            {
                indicators.Add(new("ntdll-inline-hook", "review", "Inline hook detected on ntdll.dll export",
                    $"Unexpected branch/hook prologue bytes detected at ntdll.dll!{e.Name}. Security products (AV/EDR) or overlays can also hook APIs; verify loaded modules.",
                    e.Source, [i]));
            }

            if (e.Source == "log-cleaner-traces")
            {
                if (e.Value == "cleaner-prefetch")
                    indicators.Add(new("log-cleaner-execution", "notice", "System cleanup utility execution trace",
                        $"Prefetch execution record found for {e.Name}. Routine disk/privacy maintenance tools are informational unless paired with tampering.", e.Source, [i]));
                else if (e.Value == "cleaner-installed")
                    indicators.Add(new("log-cleaner-installed", "notice", "Installed cleanup utility entry",
                        $"{e.Name} is listed among installed applications.", e.Source, [i]));
                else if (e.Value is "service-stopped" or "service-restarted-recently")
                {
                    var stopped = e.Value == "service-stopped";
                    indicators.Add(new("forensic-service-tamper", "review",
                        stopped ? "Core telemetry service stopped" : "Core telemetry service recently restarted",
                        stopped
                            ? $"{e.Name} (Windows telemetry/diagnostic service) was stopped during scan. Maintenance or admin policy can also stop services."
                            : $"{e.Name} (Windows telemetry/diagnostic service) restarted recently after boot.",
                        e.Source, [i]));
                }
                else if (e.Value == "vulnerable-driver-trace")
                {
                    if (KernelDriverAuditor.IsSignedOemHardwareMonitorDriver(e.Name, e.Signature, e.FullPath))
                    {
                        indicators.Add(new("system-utility-tool", "notice", $"OEM hardware monitoring driver ({e.Name})",
                            $"Validly signed OEM hardware monitoring/sensor driver {e.Name} in standard location ({e.FullPath ?? ""}).", e.Source, [i]));
                    }
                    else
                    {
                        indicators.Add(new("byovd-driver-trace", "review", "Known vulnerable/mapper kernel driver trace (BYOVD)",
                            $"Service registry trace matched known BYOVD / driver loader pattern for {e.Name}. Hardware monitoring software can also install kernel drivers.",
                            e.Source, [i]));
                    }
                }
            }

            if (e.Source == "eventlog-clear-audit" && e.Value is "security-log-cleared" or "system-log-cleared")
            {
                var security = e.Value == "security-log-cleared";
                indicators.Add(new("eventlog-cleared", "review",
                    security ? "Security event log cleared (Event 1102)" : "System event log cleared (Event 104)",
                    security
                        ? "Windows Security event log clear event (1102) recorded."
                        : "Windows System event log clear event (104) recorded.",
                    e.Source, [i]));
            }

            if (e.Source == "usb-file-activity" && e.Value == "usb-recent-link" && HasExtension(e.Name, ".exe", ".dll", ".bat", ".ps1", ".cmd"))
            {
                indicators.Add(new("usb-executable-link", "notice", "Executable shortcut targeting removable drive",
                    $"Recent Items shortcut points to executable {e.Name} on removable media.",
                    e.Source, [i]));
            }

            if (e.Source == "windows-usn" && e.Value is "file-deleted" or "file-renamed" && HasExtension(e.Name, ".exe", ".dll", ".pf"))
            {
                indicators.Add(new("usn-binary-deleted", "notice", "NTFS USN binary delete/rename record",
                    $"NTFS USN journal recorded delete or rename for {e.Name}. Software updates or cleanup routinely generate USN events.",
                    e.Source, [i]));
            }
            else if (extended && e.Source == "windows-usn" && HasExtension(e.Name, ".dll", ".exe", ".sys", ".node") &&
                e.RelatedName is not null && (e.RelatedName.Contains("overwritten", StringComparison.OrdinalIgnoreCase) ||
                e.RelatedName.Contains("extended", StringComparison.OrdinalIgnoreCase) ||
                e.RelatedName.Contains("truncated", StringComparison.OrdinalIgnoreCase) ||
                e.RelatedName.Contains("timestomp", StringComparison.OrdinalIgnoreCase)))
            {
                indicators.Add(new("usn-dll-modified", "review", "NTFS USN binary overwrite or timestamp/size modification",
                    $"Disk modification ({e.RelatedName}) detected for {e.Name}.",
                    e.Source, [i]));
            }

            if (e.Source == "download-history" && e.Provenance == "windows-temp-folder" && e.Value is "executable-download" or "plugin-download")
            {
                indicators.Add(new("temp-executable-artifact", "notice", "Executable or module found in Temp directory",
                    $"Executable/module ({e.Name}) observed in temporary folder. Installers and updaters commonly extract binaries to Temp.",
                    e.Source, [i]));
            }

            if (e.Source == "download-history" && e.Value == "recycle-bin-deleted" && HasExtension(e.Name, ".exe", ".dll", ".pf", ".bat", ".ps1"))
            {
                indicators.Add(new("recycle-bin-executable", "notice", "Deleted executable metadata in Recycle Bin",
                    $"Recycle Bin ($I) metadata recorded deletion of {e.Name}.",
                    e.Source, [i]));
            }

            if (extended)
            {
                if (SmartTriage.IsTrustedSignedThirdPartyWithoutTamper(e))
                {
                    // Validly signed mainstream third-party binaries do not generate anomaly indicators without tamper.
                }
                else if (IsProcessSource(e.Source) && e.Value == "foreign-module" && SmartTriage.IsActionableForeignModule(e))
                    indicators.Add(new("foreign-injected-module", "review", "Unverified module loaded from external location",
                        $"Module {e.Name} is loaded outside the process root and Windows System folders ({e.FullPath ?? "no path"}).", e.Source, [i]));
                else if (IsProcessSource(e.Source) && e.Value == "unbacked-exec-memory")
                    indicators.Add(new("unbacked-executable-memory", "review", "Unbacked executable memory region in process",
                        $"Private executable memory/PE region without a backing disk image observed in {e.Name} ({e.FullPath ?? ""}).", e.Source, [i]));
                else if (IsProcessSource(e.Source) && e.Value == "streamproof-overlay")
                    indicators.Add(new("streamproof-overlay-detected", "notice", "Capture-excluded window overlay detected",
                        $"Window for {e.Name} uses display affinity exclusion flags ({e.FullPath ?? ""}).", e.Source, [i]));
                else if (IsProcessSource(e.Source) && e.Value == "suspicious-process")
                    indicators.Add(new("suspicious-running-process", "review", "Anomalous or masquerading running process",
                        $"Process {e.Name} triggered path staging, system name masquerading, or high-risk tool detection ({e.FullPath ?? ""}).", e.Source, [i]));
                else if (IsProcessSource(e.Source) && e.Value == "dns-watchlisted-domain")
                    indicators.Add(new("dns-flagged-domain", "review", "Watchlisted domain in Windows DNS resolver cache",
                        $"Windows DNS cache contained watchlisted domain {e.Name}.", e.Source, [i]));
                else if (IsProcessSource(e.Source) && e.Value == "dps-memory-trace")
                    indicators.Add(new("dps-memory-trace", "notice", "Execution string retained in Windows DPS/PcaSvc memory",
                        $"Windows service telemetry retained execution reference for {e.Name} ({e.FullPath ?? ""}).", e.Source, [i]));
                else if (e.Value == "binary-heuristic-match")
                    indicators.Add(new("binary-heuristic-match", "review", "Unsigned binary matched heuristic signature strings",
                        $"Unsigned binary {e.Name} matched static heuristic pattern ({e.RelatedName ?? "heuristic"}) at {e.FullPath ?? "unknown path"}.", e.Source, [i]));
                else if (e.Value == "packed-unsigned-binary" &&
                         e.Signature != "trusted-offline" &&
                         !FileTrust.IsStandardSoftwareDirectoryPath(SmartTriage.NormalizeEvidencePath(e.FullPath)))
                    indicators.Add(new("packed-unsigned-binary", "notice", "High-entropy or packed unsigned executable",
                        $"Unsigned file {e.Name} has packed sections or high entropy ({e.RelatedName ?? "packed"}). Verify origin and publisher.", e.Source, [i]));
                else if (e.Source == "defender-status" && e.Value == "defender-exclusion")
                    indicators.Add(new("defender-exclusion-configured", "notice", "Microsoft Defender exclusion configured",
                        $"Microsoft Defender scan exclusion configured ({e.Name}: {e.FullPath ?? ""}).", e.Source, [i]));
                else if (e.Source == "windows-usb-history" && e.Value == "dma-pcie-device")
                    indicators.Add(new("dma-pcie-hardware", "review", "PCIe DMA / FPGA hardware controller trace",
                        $"PCIe/hardware inventory includes FPGA/DMA bridge identifier ({e.Name}) ({e.FullPath ?? ""}).", e.Source, [i]));
                else if (e.Source == "log-cleaner-traces" && e.Value == "interception-driver")
                    indicators.Add(new("input-filter-driver", "notice", "Third-party keyboard/mouse filter driver",
                        $"Input device stack contains non-default filter driver ({e.Name}) ({e.FullPath ?? ""}).", e.Source, [i]));
                else if (e.Source == "log-cleaner-traces" && e.Value == "kernel-service-installed" && SmartTriage.IsActionableKernelServiceInstall(e))
                    indicators.Add(new("kernel-service-installed", "review", "Non-standard kernel driver installed (Event 7045)",
                        $"Kernel service/driver {e.Name} installed outside System32\\drivers within last 7 days ({e.FullPath ?? ""}).", e.Source, [i]));
                else if (e.Value == "signed-binary-patched")
                    indicators.Add(new("signed-binary-patched", "review", "Signed binary disk digest or memory code mismatch",
                        $"Signed module {e.Name} showed digest mismatch or in-memory .text section patch ({e.RelatedName ?? "patch"}) at {e.FullPath ?? ""}.", e.Source, [i]));
                else if (e.Value == "dll-hijack-proxy")
                    indicators.Add(new("dll-hijack-proxy", "review", "DLL proxy / export forwarding or tamper structure detected",
                        $"Module {e.Name} exhibited DLL proxy forwarding or companion tamper indicators ({e.RelatedName ?? "proxy"}) at {e.FullPath ?? ""}.", e.Source, [i]));
                else if (e.Value == "private-rwx-memory" && SmartTriage.IsActionablePrivateRwxMemory(e))
                    indicators.Add(new("private-rwx-memory", "review", "Large private RWX executable region in process memory",
                        $"Process {e.Name} holds a large unbacked private RWX memory allocation ({e.FullPath ?? ""}).", e.Source, [i]));
                else if (e.Value == "unsigned-kernel-driver")
                    indicators.Add(new("unsigned-kernel-driver", "review", "Unsigned or untrusted loaded kernel driver",
                        $"Loaded kernel driver {e.Name} failed offline Authenticode signature checks ({e.FullPath ?? ""}).", e.Source, [i]));
                else if (e.Value == "pe-risky-imports" &&
                         e.Signature != "trusted-offline" &&
                         FileTrust.IsHighRiskStagingPath(SmartTriage.NormalizeEvidencePath(e.FullPath)))
                    indicators.Add(new("pe-risky-imports", "review", "Unsigned PE executable imports high-risk APIs",
                        $"Unsigned PE binary {e.Name} imports sensitive API combinations ({e.RelatedName ?? ""}) at {e.FullPath ?? ""}.", e.Source, [i]));
            }

            if (extended && IsDualUseToolSource(e.Source) && (!IsProcessSource(e.Source) || e.Value is "process" or "module") &&
                DualUseToolSignal(e.Name, e.Source) is { } tool)
            {
                indicators.Add(new("system-utility-tool", tool.Severity, tool.Title, tool.Description, e.Source, [i]));
            }
        }

        if (advanced)
        {
            var script = Array.FindIndex(report.Evidence, e => e.Source == "powershell-metadata" && e.Coverage == "collected" &&
                e.Value is "protection-disable" or "eventlog-clear" or "download-execute");
            var startup = Array.FindIndex(report.Evidence, e => e.Source == "windows-autoruns" && e.Coverage == "collected" && e.LocationClass == "temporary" &&
                e.Signature is "unsigned" or "untrusted-offline" or "digest-mismatch");
            if (script >= 0 && startup >= 0)
                indicators.Add(new("startup-script-context", "review", "Temporary startup binary paired with PowerShell pattern",
                    "Scan observed an unverified temporary startup target alongside flagged PowerShell execution patterns. Inspect both targets to verify legitimacy.", "windows-autoruns", [startup, script]));
        }

        var coverage = (report.Collectors ?? []).Select(c => new EvidenceCoverage(c.Id, TitleFor(c.Id), c.Status, c.EvidenceCount, Explanation(c, advanced, extended))).ToArray();
        var total = extended ? Scope.ExtendedCollectors.Count : Scope.CollectorsFor(report.ScannerVersion).Count;
        var assessed = coverage.Count(c => c.Status == "collected");
        var overall = indicators.Any(i => i.Severity == "review") ? "review_required" : coverage.Length != total || assessed != total ? "coverage_limited" : "no_indicators";
        var title = overall switch
        {
            "review_required" => "Review Recommended",
            "coverage_limited" => "Partial Collector Coverage",
            _ => "No Anomalies Detected"
        };
        var summary = overall switch
        {
            "review_required" => "Anomalous signals or integrity mismatches require inspection; context determines risk.",
            "coverage_limited" => "Some telemetry sources were empty, restricted, or reached query bounds.",
            _ => "No suspicious anomalies or integrity failures detected across assessed Windows telemetry sources."
        };
        if (advanced && overall == "no_indicators" && indicators.Count > 0)
        {
            title = "Informational Notices";
            summary = "Only informational notices were recorded (such as system utilities or unsigned user software); no confirmed tamper anomalies were found.";
        }
        return new(advanced ? "1.2" : "1.0", overall, title, summary, [.. indicators], coverage, assessed, total);
    }

    internal static string TitleFor(string id)
    {
        if (IsProcessSource(id)) return "Running Processes & Modules";
        if (IsUserFileSource(id)) return "User-Space & Startup Files";
        if (IsPrefetchSource(id)) return "Windows Prefetch";
        if (IsAppEventSource(id)) return "Application Crash Events";
        return id switch
        {
            "defender-status" => "Microsoft Defender Status",
            "windows-security" => "Windows Security Posture",
            "windows-bam-dam" => "BAM / DAM Execution Records",
            "windows-usb-history" => "USB Device History",
            "windows-autoruns" => "Startup & Autoruns",
            "powershell-metadata" => "PowerShell Telemetry",
            "windows-usn" => "NTFS USN File Journal",
            "download-history" => "Downloads, Desktop & Temp",
            "log-cleaner-traces" => "Cleanup Tools & Kernel Drivers",
            "eventlog-clear-audit" => "Event Log Clear Audit",
            "usb-file-activity" => "Removable Drive File Activity",
            "amcache-history" => "Amcache Application Inventory",
            "shimcache-history" => "ShimCache Execution History",
            "userassist-history" => "UserAssist Execution History",
            _ => id
        };
    }

    internal static string StatusLabel(string status) => status switch
    {
        "collected" => "Collected",
        "absent" => "Absent",
        "limited" => "Limited",
        "restricted" => "Restricted",
        "unavailable" => "Unavailable",
        _ => "Unknown"
    };

    private static (string Code, string Severity, string Title, string Description)? PowerShellSignal(string? value, string? command = null)
    {
        var suffix = string.IsNullOrWhiteSpace(command) ? "" : $" (Command: {command})";
        return value switch
        {
            "protection-disable" => ("powershell-protection-change", "review", "PowerShell protection-disable command pattern",
                $"PowerShell telemetry recorded a command disabling security protection{suffix}."),
            "eventlog-clear" => ("powershell-eventlog-clear", "review", "PowerShell event-log clear pattern",
                $"PowerShell telemetry recorded an event log clearing pattern{suffix}."),
            "download-execute" => ("powershell-download-execute", "review", "PowerShell download-and-execute pattern",
                $"PowerShell telemetry recorded remote download/execution syntax{suffix}."),
            "encoded-launch" => ("powershell-encoded-launch", "notice", "Encoded PowerShell invocation",
                $"Encoded PowerShell command syntax recorded{suffix}; installers and admin scripts may also use -EncodedCommand."),
            _ => null
        };
    }

    private static (string Code, string Severity, string Title, string Description)? HistorySignal(string? preview, string? command)
    {
        var text = (preview ?? command ?? "").Trim();
        if (text.Length == 0) return null;
        string[] tamper = ["set-mppreference", "add-mppreference", "wevtutil", "clear-eventlog", "fsutil usn", "vssadmin", "sdelete", "cipher /w"];
        if (tamper.Any(k => text.Contains(k, StringComparison.OrdinalIgnoreCase)))
            return ("powershell-history-suspicious", "review", "PowerShell history security/log modification command",
                $"PSReadLine history includes protection or event/USN log command{(string.IsNullOrWhiteSpace(command) ? "" : $" ({command})")}.");
        string[] network = ["downloadstring", "downloadfile", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "certutil", "http://", "https://", "iex ", "irm ", "invoke-expression", "-encodedcommand", "-enc "];
        if (network.Any(k => text.Contains(k, StringComparison.OrdinalIgnoreCase)))
            return ("powershell-history-network", "notice", "PowerShell history remote fetch or dynamic eval command",
                $"PSReadLine history includes web transfer or dynamic execution command{(string.IsNullOrWhiteSpace(command) ? "" : $" ({command})")}.");
        return null;
    }

    private static bool HasExtension(string? name, params string[] extensions) =>
        name is not null && extensions.Any(ext => name.EndsWith(ext, StringComparison.OrdinalIgnoreCase));

    private static readonly (string Token, string DisplayName, string Severity)[] DualUseToolRules =
    [
        ("cheatengine", "Cheat Engine", "notice"),
        ("processhacker", "Process Hacker", "notice"),
        ("systeminformer", "System Informer", "notice"),
        ("x64dbg", "x64dbg", "notice"),
        ("x32dbg", "x32dbg", "notice"),
        ("autohotkey", "AutoHotkey", "notice"),
        ("tinytask", "TinyTask", "notice"),
        ("clumsy", "clumsy", "notice"),
        ("netlimiter", "NetLimiter", "notice"),
        ("extremeinjector", "Extreme Injector", "review"),
        ("xenos", "Xenos Injector", "review"),
        ("kdmapper", "kdmapper", "review"),
        ("drvmap", "drvmap", "review"),
        ("eulen", "Eulen", "review"),
        ("redengine", "redENGINE", "review"),
        ("skript", "Skript", "review"),
        ("susano", "Susano", "review"),
        ("macho", "Macho", "review"),
        ("gosth", "Gosth", "review"),
        ("tzproject", "TZProject", "review"),
        ("tzx", "TZX", "review"),
        ("lumia", "Lumia", "review"),
        ("keyser", "Keyser", "review"),
        ("hxcheats", "HX Cheats", "review"),
        ("keyauth", "KeyAuth", "notice"),
        ("pcileech", "PCILeech DMA", "review"),
        ("kmbox", "KMBox Hardware", "notice"),
        ("makcu", "Makcu Input", "notice"),
        ("interception", "Interception Driver", "notice"),
        ("usboblivion", "USBOblivion", "notice"),
        ("reclass", "ReClass", "notice"),
        ("dnspy", "dnSpy", "notice"),
        ("hxd", "HxD Hex Editor", "notice"),
        ("httpdebugger", "HTTP Debugger", "notice"),
        ("fiddler", "Fiddler", "notice"),
        ("wireshark", "Wireshark", "notice")
    ];

    private static bool IsDualUseToolSource(string source) =>
        IsProcessSource(source) || IsUserFileSource(source) || IsPrefetchSource(source) ||
        source is "windows-bam-dam" or "download-history" or "amcache-history" or
        "shimcache-history" or "userassist-history" or "usb-file-activity" or "windows-autoruns";

    private static (string Severity, string Title, string Description)? DualUseToolSignal(string? name, string source)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        var compact = NormalizeToolName(name);
        foreach (var (token, displayName, severity) in DualUseToolRules)
        {
            if (!name.Contains(token, StringComparison.OrdinalIgnoreCase) &&
                !compact.Contains(token, StringComparison.OrdinalIgnoreCase))
                continue;
            var sourceTitle = TitleFor(source);
            return severity == "notice"
                ? (severity,
                    $"System / developer utility ({displayName})",
                    $"{sourceTitle} observed \"{name}\" matching {displayName}. Admin, debugging, reverse-engineering, and network tools are informational unless tampered.")
                : (severity,
                    $"High-risk injection/tamper tool trace ({displayName})",
                    $"{sourceTitle} observed \"{name}\" matching {displayName}. Verify path and user intent.");
        }
        return null;
    }

    private static string NormalizeToolName(string value)
    {
        Span<char> buffer = value.Length <= 128 ? stackalloc char[value.Length] : new char[value.Length];
        var len = 0;
        foreach (var c in value)
        {
            if (c is not (' ' or '_' or '-')) buffer[len++] = c;
        }
        return new string(buffer[..len]);
    }

    private static string Explanation(CollectorResult result, bool advanced, bool extended)
    {
        var boundary = result.Id switch
        {
            var p when IsPrefetchSource(p) => " Inspects up to 2,048 candidate .pf files and parses up to 64 records from Windows Prefetch.",
            "windows-bam-dam" => " Reads accessible BAM/DAM execution entries (capped at 80).",
            "windows-usb-history" when extended => " Inspects USB VID/PID identifiers, device class, friendly names, and first/last timestamps (up to 80).",
            "windows-usb-history" => " Inspects USB hardware identifiers from Windows registry.",
            "windows-autoruns" when advanced => " Inspects Run/RunOnce, selected services, scheduled tasks, and WMI startup entries.",
            "windows-autoruns" => " Inspects Run/RunOnce startup entries.",
            "powershell-metadata" when extended => " Inspects last 90 days of PowerShell 4104 logs and PSReadLine history (up to 64 records).",
            "powershell-metadata" when advanced => " Inspects bounded PowerShell event logs and PSReadLine command history.",
            "powershell-metadata" => " Inspects 24-hour script log metadata.",
            "windows-usn" => " Reads bounded V2 NTFS USN journal records across up to 4 local volumes (up to 80 prioritized entries).",
            "download-history" => " Scans Downloads, Desktop, Temp, Recent Items, and Recycle Bin ($I) metadata up to 120 items.",
            "log-cleaner-traces" => " Audits cleanup tool Prefetch/uninstall traces, core telemetry service status, and kernel driver traces.",
            "eventlog-clear-audit" => " Checks Security (1102) and System (104) logs for log-clear audit events.",
            "usb-file-activity" => " Inspects removable drive shortcuts, Shellbags, RecentDocs, MountPoints2, and SetupAPI logs (up to 80 entries).",
            "amcache-history" => " Reads Amcache, AppCompat Store, Windows PCA launch logs, RADAR, and MuiCache read-only.",
            "shimcache-history" => " Reads Windows AppCompatCache (ShimCache) execution paths read-only (up to 80 entries).",
            "userassist-history" => " Reads UserAssist and FeatureUsage AppSwitched execution counters (up to 100 entries).",
            _ => ""
        };
        var limit = result.Limitation switch
        {
            "time_budget" => " 12-second collector time budget reached.",
            "record_limit" or "query_limit" => " Record or query cap reached.",
            "access_denied" => " Access denied by Windows.",
            "unsupported_format" => " Some binary formats were unsupported.",
            _ => ""
        };
        return StatusExplanation(result.Status) + boundary + limit;
    }

    private static string StatusExplanation(string status) => status switch
    {
        "collected" => "Data collected.",
        "absent" => "No matching records found.",
        "unavailable" => "Source unavailable.",
        "limited" => "Partially collected or capped.",
        _ => "Coverage status unknown."
    };
}
