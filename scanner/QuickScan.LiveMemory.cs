using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    private const uint ProcessQueryInformation = 0x0400;
    private const uint ProcessVmRead = 0x0010;
    private const uint MemCommit = 0x1000;
    private const uint MemPrivate = 0x20000;
    private const uint PageReadWrite = 0x04;
    private const uint PageExecuteRead = 0x20;
    private const uint PageExecuteReadWrite = 0x40;
    private const uint PageExecuteWriteCopy = 0x80;
    private const int GwlExStyle = -20;
    private const long WsExTopMost = 0x00000008L;
    private const long WsExTransparent = 0x00000020L;
    private const long WsExLayered = 0x00080000L;
    private const uint WdaMonitor = 0x1;
    private const uint WdaExcludeFromCapture = 0x11;

    private static readonly string[] WatchedDnsTokens =
    [
        "keyauth.win", "keyauth.cc", "eulencheats", "eulen.cc",
        "redengine", "skript.gg", "susano.gg", "gosth.gg",
        "tzproject", "lumiacheats", "keyser.gg", "machocheats",
        "hxcheats", "0xcheats", "phantomoverlay", "aimware",
        "pcileech", "dma-cheats", "cheatengine.org", "auth.gg"
    ];

    private static readonly string[] ServiceMemoryTraceTokens =
    [
        "eulen", "redengine", "skript.gg", "susano", "macho", "gosth",
        "tzproject", "lumiacheats", "keyser", "keyauth", "kdmapper",
        "drvmap", "xenos", "extremeinjector", "cheatengine", "pcileech",
        "leechcore", "kmbox", "makcu", "sdelete", "usboblivion",
        "bleachbit", "privazer", "ccleaner", "eraser", "reclass"
    ];

    private static void ScanLiveForensicSignals(
        Process[] allProcesses,
        List<Process> userSpaceTargets,
        List<Evidence> threatRecords,
        ref long inspectBudgetRemaining,
        CancellationToken token,
        Action<int, string>? uiStageProgress = null)
    {
        // 1. Unsigned / non-standard modules inside active user-space processes
        ScanForeignUserModules(userSpaceTargets, threatRecords, ref inspectBudgetRemaining, token);

        // 2. VirtualQueryEx manual-map / unbacked executable memory inside user-space processes
        ScanUnbackedExecutableMemory(userSpaceTargets, threatRecords, token);

        // 3. Streamproof external overlay detection, anomalous processes & DNS resolver cache
        uiStageProgress?.Invoke(11, "Inspecting window overlays & DNS resolver cache");
        ScanStreamproofOverlays(threatRecords, token);

        // 4. Anomalous, masquerading & unsigned high-risk running processes
        ScanSuspiciousRunningProcesses(allProcesses, threatRecords, ref inspectBudgetRemaining, token);

        // 5. DNS resolver cache watchlisted domains
        ScanDnsCacheWatchedDomains(threatRecords, token);

        // 6. DPS / PcaSvc in-memory execution telemetry strings
        uiStageProgress?.Invoke(12, "Checking Windows service memory telemetry");
        ScanServiceMemoryTraces(threatRecords, token);

        // 7. Signed EXE/DLL integrity & live memory code diff
        uiStageProgress?.Invoke(13, "Verifying binary & module integrity");
        ScanLiveBinaryAndDllIntegrity(allProcesses, userSpaceTargets, threatRecords, ref inspectBudgetRemaining, token);
    }

    private static void ScanForeignUserModules(
        List<Process> targetProcesses,
        List<Evidence> records,
        ref long budgetRemaining,
        CancellationToken token)
    {
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var added = 0;
        var deadline = Environment.TickCount64 + 1800;

        foreach (var proc in targetProcesses.Take(6))
        {
            token.ThrowIfCancellationRequested();
            if (added >= 10 || Environment.TickCount64 > deadline) break;

            string? mainDir = null;
            try { mainDir = Path.GetDirectoryName(proc.MainModule?.FileName); }
            catch (Exception e) when (e is Win32Exception or InvalidOperationException) { }

            ProcessModuleCollection? modules = null;
            try { modules = proc.Modules; }
            catch (Exception e) when (e is Win32Exception or InvalidOperationException) { continue; }

            foreach (ProcessModule module in modules)
            {
                token.ThrowIfCancellationRequested();
                if (added >= 10 || Environment.TickCount64 > deadline) break;

                string? modPath;
                string? modName;
                try
                {
                    modPath = module.FileName;
                    modName = SafeName(module.ModuleName);
                }
                catch (Exception e) when (e is Win32Exception or InvalidOperationException) { continue; }

                if (modName is null || string.IsNullOrWhiteSpace(modPath) || modPath.Any(char.IsControl))
                    continue;
                if (!seenPaths.Add(modPath)) continue;

                var isWinSystemFolder = FileTrust.IsWindowsSystemDirectoryPath(modPath);
                var isStandardDir = FileTrust.IsStandardSoftwareDirectoryPath(modPath);
                var inMainDir = mainDir is not null &&
                    modPath.StartsWith(mainDir.TrimEnd('\\') + @"\", StringComparison.OrdinalIgnoreCase);

                var threatName = FileHeuristics.IsKnownThreatName(modName) || FileHeuristics.IsKnownThreatName(modPath);
                var suspiciousPath = FileTrust.IsHighRiskStagingPath(modPath) || FileHeuristics.IsSuspiciousUserPath(modPath);

                // Official Windows system folder and routine standard install modules are excluded unless threat-named.
                if ((isWinSystemFolder || isStandardDir) && !threatName) continue;

                var (signature, signer) = FileTrust.CheckDetailed(modPath);
                if (signature == "trusted-offline" && (FileTrust.IsTrustedThirdPartySigner(signer) || (!threatName && !suspiciousPath)))
                    continue;

                if (signature != "trusted-offline")
                {
                    var heuristic = FileHeuristics.InspectBinary(modPath, ref budgetRemaining);
                    if (heuristic is { IsHeuristicMatch: true } || (heuristic is { IsPackedHighEntropy: true } && suspiciousPath))
                    {
                        var sha = TryHashSmallFile(modPath);
                        records.Add(new("windows-processes", "collected",
                            heuristic.IsHeuristicMatch ? "binary-heuristic-match" : "packed-unsigned-binary")
                        {
                            Name = modName,
                            Sha256 = sha,
                            Signature = signature,
                            RelatedName = SafeName(heuristic.SafeRuleSummary),
                            FullPath = ClipTelemetry(modPath),
                            Provenance = "windows-binary-heuristics"
                        });
                        added++;
                        continue;
                    }
                }

                // Skip routine non-OS modules sitting inside the process's own install directory or non-staging locations unless tampered/threat-named.
                if ((inMainDir || !suspiciousPath) && !threatName && signature != "digest-mismatch")
                    continue;

                records.Add(new("windows-processes", "collected", "foreign-module")
                {
                    Name = modName,
                    Signature = signature,
                    RelatedName = signer,
                    FullPath = ClipTelemetry(modPath),
                    Provenance = "windows-foreign-module-scan"
                });
                added++;
            }
        }
    }

    private static void ScanUnbackedExecutableMemory(
        List<Process> targetProcesses,
        List<Evidence> records,
        CancellationToken token)
    {
        var added = 0;
        var deadline = Environment.TickCount64 + 1800;

        foreach (var proc in targetProcesses.Take(5))
        {
            token.ThrowIfCancellationRequested();
            if (added >= 8 || Environment.TickCount64 > deadline) break;

            string safeProc;
            string? mainPath = null;
            IntPtr hProc = IntPtr.Zero;
            try
            {
                safeProc = SafeName(proc.ProcessName) ?? "process";
                try { mainPath = proc.MainModule?.FileName; } catch { }
                // Skip JIT-heavy .NET / browser / overlay hosts unless running from a high-risk staging path without a trusted signature.
                if (MemoryAnomalyScanner.IsKnownJitOrRuntimeHost(safeProc, mainPath))
                    continue;
                if (FileTrust.IsWindowsSystemDirectoryPath(mainPath))
                    continue;

                hProc = OpenProcess(ProcessQueryInformation | ProcessVmRead, false, (uint)proc.Id);
                if (hProc == IntPtr.Zero) continue;

                var address = 0x10000L;
                const long maxUserAddress = 0x7FFFFFFEFFFFL;
                var mbiSize = (UIntPtr)Marshal.SizeOf<MemoryBasicInformation>();
                var headerBuf = new byte[4096];
                var scanBuf = new byte[131072];

                for (var iter = 0; iter < 24000 && address < maxUserAddress && added < 8; iter++)
                {
                    if ((iter & 63) == 0)
                    {
                        token.ThrowIfCancellationRequested();
                        if (Environment.TickCount64 > deadline) break;
                    }

                    if (VirtualQueryEx(hProc, (IntPtr)address, out var mbi, mbiSize) == UIntPtr.Zero)
                        break;

                    var regionSize = (long)mbi.RegionSize;
                    if (regionSize <= 0) break;

                    var nextAddress = address + regionSize;
                    if (nextAddress <= address) break;

                    var isPrivateExec =
                        mbi.State == MemCommit &&
                        mbi.Type == MemPrivate &&
                        mbi.Protect is PageExecuteRead or PageExecuteReadWrite or PageExecuteWriteCopy &&
                        regionSize >= 32768 &&
                        regionSize <= 64L * 1024 * 1024;

                    if (isPrivateExec && ReadProcessMemory(hProc, mbi.BaseAddress, headerBuf, headerBuf.Length, out var readHeader) && readHeader >= 0x80)
                    {
                        var reason = (string?)null;
                        if (FileHeuristics.IsValidPeHeader(headerBuf.AsSpan(0, (int)readHeader)))
                        {
                            reason = "PE/MZ manual-map";
                        }
                        else
                        {
                            var toRead = (int)Math.Min(regionSize, scanBuf.Length);
                            if (mbi.Protect == PageExecuteReadWrite &&
                                ReadProcessMemory(hProc, mbi.BaseAddress, scanBuf, toRead, out var readBody) &&
                                readBody >= 64 &&
                                FileHeuristics.HasDirectIndicatorString(scanBuf.AsSpan(0, (int)readBody), out var matchedRule))
                            {
                                reason = $"RWX pattern ({matchedRule})";
                            }
                        }

                        if (reason is not null)
                        {
                            var protectLabel = mbi.Protect == PageExecuteReadWrite ? "RWX" :
                                mbi.Protect == PageExecuteRead ? "RX" : "WCX";
                            records.Add(new("windows-processes", "collected", "unbacked-exec-memory")
                            {
                                Name = safeProc,
                                RelatedName = mainPath,
                                FullPath = ClipTelemetry(
                                    $"Unbacked {protectLabel} @ 0x{mbi.BaseAddress.ToInt64():X} ({regionSize / 1024} KB) · {reason}"),
                                Provenance = "windows-memory-region-scan"
                            });
                            added++;
                        }
                    }

                    address = nextAddress;
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception) { }
            finally
            {
                if (hProc != IntPtr.Zero) CloseHandle(hProc);
            }
        }
    }

    private static void ScanStreamproofOverlays(List<Evidence> records, CancellationToken token)
    {
        var candidates = new List<(IntPtr Hwnd, uint Affinity, long ExStyle, int Pid)>();
        EnumWindowsProc callback = (hwnd, lParam) =>
        {
            if (candidates.Count >= 24) return false;
            try
            {
                if (!IsWindowVisible(hwnd)) return true;
                if (!GetWindowDisplayAffinity(hwnd, out var affinity)) return true;
                if ((affinity & 0x11u) == 0u) return true;
                _ = GetWindowThreadProcessId(hwnd, out var pid);
                if (pid == 0 || pid == (uint)Environment.ProcessId) return true;
                var exStyle = GetWindowLongPtrCompat(hwnd, GwlExStyle).ToInt64();
                candidates.Add((hwnd, affinity, exStyle, (int)pid));
            }
            catch (Exception) { }
            return true;
        };

        try
        {
            EnumWindows(callback, IntPtr.Zero);
            GC.KeepAlive(callback);
        }
        catch (Exception) { return; }

        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(winDir)) winDir = @"C:\Windows";
        var progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var progFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

        var seenPids = new HashSet<int>();
        var added = 0;
        var deadline = Environment.TickCount64 + 1500;

        foreach (var item in candidates)
        {
            token.ThrowIfCancellationRequested();
            if (added >= 6 || Environment.TickCount64 > deadline) break;
            if (!seenPids.Add(item.Pid)) continue;

            try
            {
                using var proc = Process.GetProcessById(item.Pid);
                var safeName = SafeName(proc.ProcessName) ?? "overlay";
                string? exePath = null;
                try { exePath = proc.MainModule?.FileName; }
                catch (Exception e) when (e is Win32Exception or InvalidOperationException) { }

                var isOverlayStyle = (item.ExStyle & WsExTopMost) != 0 &&
                    ((item.ExStyle & WsExLayered) != 0 || (item.ExStyle & WsExTransparent) != 0);

                var (signature, signer) = exePath is not null ? FileTrust.CheckDetailed(exePath) : ("unavailable", (string?)null);
                var inSystemOrProgramFiles = exePath is not null &&
                    (exePath.StartsWith(winDir.TrimEnd('\\') + @"\", StringComparison.OrdinalIgnoreCase) ||
                     (!string.IsNullOrEmpty(progFiles) && exePath.StartsWith(progFiles.TrimEnd('\\') + @"\", StringComparison.OrdinalIgnoreCase)) ||
                     (!string.IsNullOrEmpty(progFilesX86) && exePath.StartsWith(progFilesX86.TrimEnd('\\') + @"\", StringComparison.OrdinalIgnoreCase)));

                var threatName = FileHeuristics.IsKnownThreatName(safeName) || FileHeuristics.IsKnownThreatName(exePath);
                if (signature == "trusted-offline" && (FileTrust.IsMicrosoftSigner(signer) || (inSystemOrProgramFiles && !threatName && !isOverlayStyle)))
                    continue;

                var titleBuf = new StringBuilder(128);
                _ = GetWindowTextW(item.Hwnd, titleBuf, titleBuf.Capacity);
                var titleClean = new string(titleBuf.ToString().Where(c => !char.IsControl(c)).ToArray()).Trim();
                var affLabel = (item.Affinity & WdaExcludeFromCapture) == WdaExcludeFromCapture
                    ? "WDA_EXCLUDEFROMCAPTURE"
                    : item.Affinity == WdaMonitor ? "WDA_MONITOR" : $"0x{item.Affinity:X}";

                records.Add(new("windows-processes", "collected", "streamproof-overlay")
                {
                    Name = safeName,
                    Signature = signature,
                    RelatedName = signer ?? titleClean,
                    FullPath = ClipTelemetry(
                        exePath ?? $"DisplayAffinity ({affLabel}{(isOverlayStyle ? "+TopMostOverlay" : "")}) [{titleClean}]"),
                    Provenance = "windows-overlay-affinity-scan"
                });
                added++;
            }
            catch (Exception e) when (e is ArgumentException or Win32Exception or InvalidOperationException) { }
        }
    }

    private static void ScanSuspiciousRunningProcesses(
        Process[] allProcesses,
        List<Evidence> records,
        ref long budgetRemaining,
        CancellationToken token)
    {
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var added = 0;
        var deadline = Environment.TickCount64 + 1500;

        foreach (var proc in allProcesses)
        {
            token.ThrowIfCancellationRequested();
            if (added >= 8 || Environment.TickCount64 > deadline) break;

            string rawName;
            try { rawName = proc.ProcessName; }
            catch (InvalidOperationException) { continue; }
            if (string.IsNullOrWhiteSpace(rawName) || proc.Id == Environment.ProcessId) continue;

            string? path = null;
            try { path = proc.MainModule?.FileName; }
            catch (Exception e) when (e is Win32Exception or InvalidOperationException) { }

            var safeName = SafeName(rawName);
            if (safeName is null) continue;

            var isMasq = FileHeuristics.IsMasqueradingSystemProcess(rawName, path);
            var isThreat = FileHeuristics.IsKnownThreatName(rawName) || FileHeuristics.IsKnownThreatName(path);
            var isSuspPath = FileTrust.IsHighRiskStagingPath(path) ||
                (!FileTrust.IsStandardSoftwareDirectoryPath(path) && FileHeuristics.IsSuspiciousUserPath(path));

            if (!isMasq && !isThreat && !isSuspPath) continue;
            if (path is not null && !seenPaths.Add(path)) continue;

            var (sig, signer) = path is not null ? FileTrust.CheckDetailed(path) : ("unavailable", (string?)null);
            if (sig == "trusted-offline" && (FileTrust.IsTrustedThirdPartySigner(signer) || FileTrust.IsWindowsSystemDirectoryPath(path) || (!isMasq && !isThreat)))
                continue;

            if (path is not null && sig != "trusted-offline")
            {
                var heuristic = FileHeuristics.InspectBinary(path, ref budgetRemaining);
                if (heuristic is { IsHeuristicMatch: true } || heuristic is { IsPackedHighEntropy: true })
                {
                    records.Add(new("windows-processes", "collected",
                        heuristic.IsHeuristicMatch ? "binary-heuristic-match" : "packed-unsigned-binary")
                    {
                        Name = safeName,
                        Sha256 = TryHashSmallFile(path),
                        Signature = sig,
                        RelatedName = SafeName(heuristic.SafeRuleSummary),
                        FullPath = ClipTelemetry(path),
                        Provenance = "windows-binary-heuristics"
                    });
                    added++;
                    continue;
                }
            }

            var reason = isMasq
                ? $"System process masquerading ({sig})"
                : isThreat
                    ? $"Matched security/risk tool name ({sig})"
                    : $"Unsigned process running from staging directory ({sig})";

            DateTimeOffset? started = null;
            try
            {
                var t = proc.StartTime.ToUniversalTime();
                started = t <= DateTimeOffset.UtcNow ? t : DateTimeOffset.UtcNow;
            }
            catch (Exception e) when (e is Win32Exception or InvalidOperationException) { }

            records.Add(new("windows-processes", "collected", "suspicious-process")
            {
                Name = safeName,
                ObservedAt = started,
                Signature = sig,
                RelatedName = signer ?? reason,
                FullPath = ClipTelemetry(path ?? reason),
                Provenance = "windows-process-anomaly-scan"
            });
            added++;
        }
    }

    private static void ScanDnsCacheWatchedDomains(List<Evidence> records, CancellationToken token)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var added = 0;
        try
        {
            var ipconfigPath = Path.Combine(Environment.SystemDirectory, "ipconfig.exe");
            if (!File.Exists(ipconfigPath)) return;
            var start = new ProcessStartInfo(ipconfigPath, "/displaydns")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Environment.SystemDirectory
            };
            using var process = Process.Start(start);
            if (process is null) return;
            try
            {
                var stdoutTask = process.StandardOutput.ReadToEndAsync(token);
                var stderrTask = process.StandardError.ReadToEndAsync(token);
                if (!process.WaitForExit(2500))
                {
                    try { process.Kill(); } catch { }
                    return;
                }
                var output = stdoutTask.GetAwaiter().GetResult();
                _ = stderrTask.GetAwaiter().GetResult();
                if (process.ExitCode != 0 || string.IsNullOrWhiteSpace(output)) return;

                foreach (var rawLine in output.Split('\n'))
                {
                    token.ThrowIfCancellationRequested();
                    if (added >= 6) break;
                    var line = rawLine.Trim();
                    if (line.Length == 0 || line.StartsWith('-')) continue;
                    var colon = line.IndexOf(':');
                    var candidate = colon >= 0 ? line[(colon + 1)..].Trim() : line;
                    if (candidate.Length is < 3 or > 255) continue;
                    var domain = candidate.Split(' ', StringSplitOptions.RemoveEmptyEntries)[0].TrimEnd('.');
                    if (domain.Length < 3 || !domain.Contains('.')) continue;

                    foreach (var watchedDomain in WatchedDnsTokens)
                    {
                        if (!domain.Contains(watchedDomain, StringComparison.OrdinalIgnoreCase)) continue;
                        if (!seen.Add(domain)) break;
                        var safeDomain = SafeName(domain) ?? "flagged-domain";
                        records.Add(new("windows-processes", "collected", "dns-watchlisted-domain")
                        {
                            Name = safeDomain,
                            FullPath = ClipTelemetry($"DNS resolver cache entry: {domain}"),
                            Provenance = "windows-dns-cache-scan"
                        });
                        added++;
                        break;
                    }
                }
            }
            catch (OperationCanceledException)
            {
                if (!process.HasExited) try { process.Kill(); } catch { }
                throw;
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception) { }
    }

    private static void ScanServiceMemoryTraces(List<Evidence> records, CancellationToken token)
    {
        IntPtr scm = IntPtr.Zero;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var added = 0;
        var deadline = Environment.TickCount64 + 1500;

        try
        {
            scm = OpenSCManagerW(null, null, 0x0001);
            if (scm == IntPtr.Zero) return;

            foreach (var serviceName in new[] { "DPS", "PcaSvc" })
            {
                if (added >= 6 || Environment.TickCount64 > deadline) break;
                token.ThrowIfCancellationRequested();

                IntPtr svc = IntPtr.Zero;
                uint pid = 0;
                try
                {
                    svc = OpenServiceW(scm, serviceName, 0x0004);
                    if (svc == IntPtr.Zero) continue;
                    var status = new SERVICE_STATUS_PROCESS();
                    if (QueryServiceStatusEx(svc, 0, ref status, Marshal.SizeOf<SERVICE_STATUS_PROCESS>(), out _))
                        pid = status.dwProcessId;
                }
                finally
                {
                    if (svc != IntPtr.Zero) CloseServiceHandle(svc);
                }

                if (pid == 0) continue;

                IntPtr hProc = IntPtr.Zero;
                try
                {
                    hProc = OpenProcess(ProcessQueryInformation | ProcessVmRead, false, pid);
                    if (hProc == IntPtr.Zero) continue;

                    var address = 0x10000L;
                    const long maxAddr = 0x7FFFFFFEFFFFL;
                    var mbiSize = (UIntPtr)Marshal.SizeOf<MemoryBasicInformation>();
                    var buf = new byte[262144];
                    long totalBytesRead = 0;

                    for (var iter = 0; iter < 12000 && address < maxAddr && totalBytesRead < 48L * 1024 * 1024 && added < 6; iter++)
                    {
                        if ((iter & 31) == 0)
                        {
                            token.ThrowIfCancellationRequested();
                            if (Environment.TickCount64 > deadline) break;
                        }

                        if (VirtualQueryEx(hProc, (IntPtr)address, out var mbi, mbiSize) == UIntPtr.Zero)
                            break;
                        var regionSize = (long)mbi.RegionSize;
                        if (regionSize <= 0 || address + regionSize <= address) break;

                        if (mbi.State == MemCommit &&
                            mbi.Type == MemPrivate &&
                            mbi.Protect == PageReadWrite &&
                            regionSize is >= 4096 and <= 16L * 1024 * 1024)
                        {
                            var toRead = (int)Math.Min(regionSize, buf.Length);
                            if (ReadProcessMemory(hProc, mbi.BaseAddress, buf, toRead, out var read) && read >= 64)
                            {
                                totalBytesRead += (long)read;
                                var span = buf.AsSpan(0, (int)read);
                                foreach (var tok in ServiceMemoryTraceTokens)
                                {
                                    if (!FileHeuristics.ContainsAsciiOrUtf16IgnoreCase(span, tok)) continue;
                                    if (!seen.Add(tok)) continue;
                                    var safeHit = SafeName(tok) ?? "trace";
                                    records.Add(new("windows-processes", "collected", "dps-memory-trace")
                                    {
                                        Name = safeHit,
                                        FullPath = ClipTelemetry($"{serviceName} service memory telemetry string: {tok}"),
                                        Provenance = "windows-dps-memory-scan"
                                    });
                                    added++;
                                    if (added >= 6) break;
                                }
                            }
                        }

                        address += regionSize;
                    }
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception) { }
                finally
                {
                    if (hProc != IntPtr.Zero) CloseHandle(hProc);
                }
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception) { }
        finally
        {
            if (scm != IntPtr.Zero) CloseServiceHandle(scm);
        }
    }

    private static string? TryHashSmallFile(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length > 32L * 1024 * 1024) return null;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536);
            using var sha = SHA256.Create();
            return Convert.ToHexString(sha.ComputeHash(fs));
        }
        catch (Exception) { return null; }
    }

    private static string? ClipTelemetry(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var cleaned = new string(text.Where(c => !char.IsControl(c)).ToArray()).Trim();
        if (cleaned.Length == 0) return null;
        return cleaned.Length <= 512 ? cleaned : cleaned[..512];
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

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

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

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetWindowDisplayAffinity(IntPtr hWnd, out uint pdwAffinity);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetWindowTextW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr GetWindowLongPtr64(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetWindowLong32(IntPtr hWnd, int nIndex);

    private static IntPtr GetWindowLongPtrCompat(IntPtr hWnd, int nIndex) =>
        IntPtr.Size == 8 ? GetWindowLongPtr64(hWnd, nIndex) : new IntPtr(GetWindowLong32(hWnd, nIndex));
}
