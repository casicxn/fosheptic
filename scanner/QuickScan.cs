using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    private readonly HashSet<string> _runningExecutables = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<Evidence> _evidence = [];
    private readonly List<CollectorResult> _collectors = [];
    private WireNetworkConnection[]? _networkSnapshot;
    private WireMemoryAnomaly[]? _memoryAnomalySnapshot;
    private WireKernelDriver[]? _kernelDriverSnapshot;

    internal async Task<ScanReport> Collect(Func<int, Task> progress, CancellationToken token, Action<int, string>? uiStageProgress = null)
    {
        var started = DateTimeOffset.UtcNow;
        await Capture("windows-processes", ct => ProcessEvidence(ct, uiStageProgress), token);
        await progress(_collectors.Count);
        await Capture("user-files", FileEvidence, token);
        await progress(_collectors.Count);
        await Capture("windows-prefetch", PrefetchEvidence, token);
        await progress(_collectors.Count);
        await Capture("application-events", CrashEvidence06, token);
        await progress(_collectors.Count);
        await Capture("defender-status", DefenderEvidence, token);
        await progress(_collectors.Count);

        await Capture("windows-security", WindowsSecurityEvidence, token);
        await progress(_collectors.Count);

        await Capture("windows-bam-dam", BamDamEvidence, token);
        await progress(_collectors.Count);
        await Capture("windows-usb-history", UsbHistoryEvidence, token);
        await progress(_collectors.Count);
        await Capture("windows-autoruns", AutorunEvidence06, token);
        await progress(_collectors.Count);
        await Capture("powershell-metadata", PowerShellEvidence06, token);
        await progress(_collectors.Count);
        await Capture("windows-usn", UsnEvidence, token);
        await progress(_collectors.Count);
        await Capture("download-history", DownloadHistoryEvidence, token);
        await progress(_collectors.Count);
        await Capture("log-cleaner-traces", LogCleanerTracesEvidence, token);
        await progress(_collectors.Count);
        await Capture("eventlog-clear-audit", EventLogClearEvidence, token);
        await progress(_collectors.Count);
        await Capture("usb-file-activity", UsbFileActivityEvidence, token);
        await progress(_collectors.Count);
        await Capture("amcache-history", AmcacheEvidence, token);
        await progress(_collectors.Count);
        await Capture("shimcache-history", ShimCacheEvidence, token);
        await progress(_collectors.Count);
        await Capture("userassist-history", UserAssistEvidence, token);
        await progress(_collectors.Count);

        EnrichWithDeepInspectionModules(token);

        return new ScanReport(2, Scope.Version, started, DateTimeOffset.UtcNow, [.. _evidence])
        {
            Collectors = [.. _collectors],
            Findings = [],
            NetworkConnections = _networkSnapshot,
            MemoryAnomalies = _memoryAnomalySnapshot,
            KernelDrivers = _kernelDriverSnapshot
        };
    }

    private void EnrichWithDeepInspectionModules(CancellationToken token)
    {
        try
        {
            token.ThrowIfCancellationRequested();
            var connections = NetworkConnectionMapper.GetLiveConnections();
            _networkSnapshot = connections
                .Take(200)
                .Select(c => new WireNetworkConnection(
                    c.Protocol, c.LocalAddress, c.LocalPort, c.RemoteAddress, c.RemotePort,
                    c.State, c.Pid, c.ProcessName, c.ExecutablePath, c.ClassificationLabel))
                .ToArray();

            foreach (var conn in connections
                .Where(c => c.State == "ESTABLISHED" && c.Classification != FileClassification.WindowsOS &&
                            !string.IsNullOrWhiteSpace(c.RemoteAddress) && c.RemoteAddress != "0.0.0.0")
                .Take(12))
            {
                _evidence.Add(new("windows-processes", "collected", "network-connection")
                {
                    Name = $"{conn.ProcessName} ({conn.RemoteAddress}:{conn.RemotePort})",
                    FullPath = string.IsNullOrWhiteSpace(conn.ExecutablePath) ? null : conn.ExecutablePath,
                    Signature = conn.SignatureStatus,
                    RelatedName = conn.Publisher,
                    Provenance = "windows-iphlpapi-table"
                });
            }
        }
        catch (OperationCanceledException) { throw; }
        catch { }

        try
        {
            token.ThrowIfCancellationRequested();
            var anomalies = MemoryAnomalyScanner.ScanRunningProcesses();
            _memoryAnomalySnapshot = anomalies
                .Take(64)
                .Select(a => new WireMemoryAnomaly(
                    a.Pid, a.ProcessName, a.ExecutablePath, a.AddressHex,
                    a.RegionSizeBytes, a.Protection, a.AnomalyKind, a.Summary))
                .ToArray();

            foreach (var anom in anomalies.Take(10))
            {
                _evidence.Add(new("windows-processes", "collected",
                    anom.AnomalyKind == "unbacked-pe-header" ? "unbacked-exec-memory" : "private-rwx-memory")
                {
                    Name = anom.ProcessName,
                    RelatedName = string.IsNullOrWhiteSpace(anom.ExecutablePath) ? null : anom.ExecutablePath,
                    FullPath = $"{anom.AddressHex} ({anom.Protection}, {anom.RegionSizeBytes / 1024} KB) · {anom.Summary}",
                    Provenance = "windows-memory-region-scan"
                });
            }
        }
        catch (OperationCanceledException) { throw; }
        catch { }

        try
        {
            token.ThrowIfCancellationRequested();
            var drivers = KernelDriverAuditor.AuditLoadedDrivers();
            _kernelDriverSnapshot = drivers
                .Take(250)
                .Select(d => new WireKernelDriver(
                    d.DriverName, d.NormalizedPath, d.BaseAddressHex, d.SignatureStatus, d.Signer,
                    d.IsKnownVulnerableByovd, d.ByovdMatchReason,
                    SmartTriage.ClassificationLabel(d.Classification)))
                .ToArray();

            foreach (var drv in drivers.Where(d => d.IsKnownVulnerableByovd || d.IsUnsignedOrUntrusted).Take(12))
            {
                _evidence.Add(new("log-cleaner-traces", "collected",
                    drv.IsKnownVulnerableByovd ? "vulnerable-driver-trace" : "unsigned-kernel-driver")
                {
                    Name = drv.DriverName,
                    FullPath = drv.NormalizedPath,
                    Sha256 = string.IsNullOrEmpty(drv.Sha256) ? null : drv.Sha256,
                    Signature = drv.SignatureStatus,
                    RelatedName = drv.ByovdMatchReason ?? drv.Signer,
                    Provenance = "windows-kernel-driver-audit"
                });
            }
        }
        catch (OperationCanceledException) { throw; }
        catch { }
    }

    private async Task Capture(string id, Func<CancellationToken, Task<Collection>> collect, CancellationToken token)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(12));
        var budgetToken = budget.Token;
        Collection result;
        try { result = await Task.Run(() => collect(budgetToken), token).WaitAsync(budgetToken); }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            result = new("limited", [], "time_budget");
        }
        catch (UnauthorizedAccessException)
        {
            result = new("unavailable", [], "access_denied");
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 5)
        {
            result = new("unavailable", [], "access_denied");
        }
        catch (Exception) when (!token.IsCancellationRequested)
        {
            result = new("unavailable", [], "source_error");
        }
        token.ThrowIfCancellationRequested();
        if (result.RunningExecutables is { } executables)
        {
            _runningExecutables.Clear();
            _runningExecutables.UnionWith(executables);
        }
        _evidence.AddRange(result.Records);
        _collectors.Add(new(id, result.Status, result.Records.Count, result.Limitation));
    }

    private sealed record Collection(string Status, IReadOnlyList<Evidence> Records, string? Limitation = null, IReadOnlyList<string>? RunningExecutables = null);

    private static string? SafeName(string? name) => name is { Length: >= 1 and <= 100 } &&
        name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or ' ') ? name : null;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr GetModuleHandleW(string lpModuleName);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr GetCurrentProcess();

    private Task<Collection> ProcessEvidence(CancellationToken token, Action<int, string>? uiStageProgress = null)
    {
        uiStageProgress?.Invoke(10, "Inspecting active Windows & user processes");
        const int processCap = 50;
        var threatRecords = new List<Evidence>();
        var coreRecords = new List<Evidence>();
        var userSpaceTargets = new List<Process>();
        var executables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenProcessPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var limited = false;
        var detailedCount = 0;
        long inspectBudget = FileHeuristics.DefaultTotalInspectBudget;
        var processes = Process.GetProcesses();
        try
        {
            foreach (var process in processes)
            {
                token.ThrowIfCancellationRequested();
                if (process.Id <= 4 || process.Id == Environment.ProcessId) continue;

                string processName;
                try { processName = process.ProcessName; }
                catch (InvalidOperationException) { continue; }
                var name = SafeName(processName);
                if (name is null) continue;

                string? processPath = null;
                try
                {
                    var path = process.MainModule?.FileName;
                    if (!string.IsNullOrWhiteSpace(path) && path.Length <= 512 && !path.Any(char.IsControl))
                        processPath = path;
                }
                catch (Exception error) when (error is Win32Exception or InvalidOperationException)
                {
                    limited = true;
                    continue;
                }

                if (processPath is null) continue;

                var isWindowsSys = FileTrust.IsWindowsSystemDirectoryPath(processPath);
                if (!isWindowsSys && userSpaceTargets.Count < 8)
                    userSpaceTargets.Add(process);

                if (Path.GetPathRoot(processPath) is { Length: 3 } root && root[1] == ':' && !isWindowsSys)
                    executables.Add(processPath);

                // Prioritize non-OS user processes in core process listing; skip duplicate path instances.
                if (isWindowsSys || !seenProcessPaths.Add(processPath)) continue;
                if (++detailedCount > 14) { limited = true; continue; }

                DateTimeOffset? started = null;
                try
                {
                    var rawStart = process.StartTime.ToUniversalTime();
                    var utcNow = DateTime.UtcNow;
                    started = rawStart > utcNow ? utcNow : rawStart;
                }
                catch (Exception error) when (error is Win32Exception or InvalidOperationException) { limited = true; }

                var (procSig, procSigner) = FileTrust.CheckDetailed(processPath);
                (string Name, string? FullPath)[] modules = [];
                try
                {
                    modules = process.Modules.Cast<ProcessModule>()
                        .Select(module => (
                            Name: SafeName(module.ModuleName),
                            FullPath: module.FileName is { Length: >= 1 and <= 512 } fn && !fn.Any(char.IsControl) ? fn : null))
                        .Where(m => m.Name is not null &&
                                    !string.Equals(m.FullPath, processPath, StringComparison.OrdinalIgnoreCase) &&
                                    !FileTrust.IsWindowsSystemDirectoryPath(m.FullPath))
                        .Select(m => (Name: m.Name!, m.FullPath))
                        .DistinctBy(m => m.Name, StringComparer.OrdinalIgnoreCase)
                        .Take(2)
                        .ToArray();
                }
                catch (Exception error) when (error is Win32Exception or InvalidOperationException)
                {
                    limited = true;
                }

                coreRecords.Add(new("windows-processes", "collected", "process")
                {
                    Name = name,
                    ObservedAt = started,
                    FullPath = processPath,
                    Signature = procSig,
                    RelatedName = procSigner,
                    Provenance = "windows-process-api"
                });

                foreach (var module in modules)
                {
                    var (modSig, modSigner) = module.FullPath is not null
                        ? FileTrust.CheckDetailed(module.FullPath)
                        : ("unavailable", (string?)null);
                    coreRecords.Add(new("windows-processes", "collected", "module")
                    {
                        Name = module.Name,
                        FullPath = module.FullPath,
                        Signature = modSig,
                        RelatedName = modSigner,
                        Provenance = "windows-process-module-api"
                    });
                }
            }

            // Live memory & integrity sweep across user-space processes, overlays, DNS cache & DPS/PcaSvc service memory.
            ScanLiveForensicSignals(processes, userSpaceTargets, threatRecords, ref inspectBudget, token, uiStageProgress);
        }
        finally
        {
            foreach (var process in processes) process.Dispose();
        }

        CheckNtdllInlineHooks(threatRecords, token);

        var records = new List<Evidence>(processCap);
        foreach (var item in threatRecords)
        {
            if (records.Count >= processCap) { limited = true; break; }
            records.Add(item);
        }
        foreach (var item in coreRecords)
        {
            if (records.Count >= processCap) { limited = true; break; }
            records.Add(item);
        }

        return Task.FromResult(limited ? new Collection("limited", records, "process_or_module_access", [.. executables]) :
            new Collection(records.Count == 0 ? "absent" : "collected", records, RunningExecutables: [.. executables]));
    }

    private static void CheckNtdllInlineHooks(List<Evidence> records, CancellationToken token)
    {
        string[] watchedExports = [
            "NtQuerySystemInformation",
            "NtOpenProcess",
            "NtReadVirtualMemory",
            "NtQueryVirtualMemory",
            "NtProtectVirtualMemory"
        ];
        try
        {
            var hNtdll = GetModuleHandleW("ntdll.dll");
            if (hNtdll == IntPtr.Zero) return;
            var self = GetCurrentProcess();
            var buf = new byte[12];
            foreach (var exportName in watchedExports)
            {
                token.ThrowIfCancellationRequested();
                var addr = GetProcAddress(hNtdll, exportName);
                if (addr == IntPtr.Zero) continue;
                // Use ReadProcessMemory instead of Marshal.Copy so guarded/hooked pages cannot raise uncatchable AccessViolationException.
                if (!ReadProcessMemory(self, addr, buf, buf.Length, out var bytesRead) || (int)bytesRead < 12)
                    continue;

                var hooked = buf[0] == 0xE9 ||
                             (buf[0] == 0xFF && buf[1] == 0x25) ||
                             (buf[0] == 0x68 && buf[5] == 0xC3) ||
                             (buf[0] == 0x48 && buf[1] == 0xB8 && buf[10] == 0xFF && (buf[11] == 0xE0 || buf[11] == 0xD0));
                if (hooked)
                {
                    records.Add(new("windows-processes", "collected", "inline-hook-detected")
                    {
                        Name = exportName,
                        FullPath = $"Inline hook byte (0x{buf[0]:X2}) detected at ntdll.dll!{exportName}",
                        Provenance = "windows-ntdll-hook-check"
                    });
                }
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception) { }
    }
}
