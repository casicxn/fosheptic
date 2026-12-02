using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    private const uint MemImage = 0x1000000;

    private static readonly HashSet<string> IntegrityHostProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Spotify", "Discord", "DiscordCanary", "DiscordPTB", "obs64", "steam", "steamwebhelper", "Overwolf", "Medal", "MedalEncoder"
    };

    private static readonly HashSet<string> HighValueWatchedDlls = new(StringComparer.OrdinalIgnoreCase)
    {
        "spotify.dll", "d3d11.dll", "dxgi.dll", "dinput8.dll", "version.dll",
        "winmm.dll", "winhttp.dll", "dbghelp.dll", "msimg32.dll", "xinput1_3.dll",
        "xinput1_4.dll", "libcef.dll", "chrome_elf.dll", "discord_voice.node",
        "uxtheme.dll", "dwmapi.dll",
        "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "ws2_32.dll"
    };

    private static void ScanLiveBinaryAndDllIntegrity(
        Process[] allProcesses,
        List<Process> userTargetProcesses,
        List<Evidence> records,
        ref long inspectBudgetRemaining,
        CancellationToken token)
    {
        var deadline = Environment.TickCount64 + 1800;
        var added = 0;
        var candidates = new List<(Process Proc, bool IsUserTarget)>(8);
        var seenPids = new HashSet<int>();

        foreach (var target in userTargetProcesses)
        {
            if (candidates.Count >= 6) break;
            try
            {
                if (seenPids.Add(target.Id)) candidates.Add((target, true));
            }
            catch { }
        }
        foreach (var p in allProcesses)
        {
            if (candidates.Count >= 8) break;
            try
            {
                if (p.Id == Environment.ProcessId) continue;
                var pn = p.ProcessName;
                if (IntegrityHostProcessNames.Contains(pn) && seenPids.Add(p.Id))
                    candidates.Add((p, false));
            }
            catch { }
        }

        var seenFindings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var (proc, isUserTarget) in candidates)
        {
            token.ThrowIfCancellationRequested();
            if (added >= 12 || Environment.TickCount64 > deadline) break;

            string safeProc;
            IntPtr hProc = IntPtr.Zero;
            ProcessModuleCollection? modules = null;
            string? mainExePath = null;
            try
            {
                safeProc = SafeName(proc.ProcessName) ?? "process";
                mainExePath = proc.MainModule?.FileName;
                modules = proc.Modules;
                hProc = OpenProcess(ProcessQueryInformation | ProcessVmRead, false, (uint)proc.Id);
            }
            catch (Exception e) when (e is Win32Exception or InvalidOperationException)
            {
                if (hProc != IntPtr.Zero) CloseHandle(hProc);
                continue;
            }

            try
            {
                if (modules is null) continue;
                var moduleChecks = 0;
                foreach (ProcessModule mod in modules)
                {
                    token.ThrowIfCancellationRequested();
                    if (added >= 12 || Environment.TickCount64 > deadline || moduleChecks >= 28) break;

                    string? modPath;
                    string? modName;
                    IntPtr baseAddr;
                    int modMemSize;
                    try
                    {
                        modPath = mod.FileName;
                        modName = mod.ModuleName;
                        baseAddr = mod.BaseAddress;
                        modMemSize = mod.ModuleMemorySize;
                    }
                    catch (Exception e) when (e is Win32Exception or InvalidOperationException) { continue; }

                    if (string.IsNullOrWhiteSpace(modPath) || string.IsNullOrWhiteSpace(modName) || modPath.Any(char.IsControl))
                        continue;

                    var isMainExe = mainExePath is not null && modPath.Equals(mainExePath, StringComparison.OrdinalIgnoreCase);
                    var isHighValue = HighValueWatchedDlls.Contains(modName);
                    var isInSysFolder = FileTrust.IsWindowsSystemDirectoryPath(modPath);

                    if (!isMainExe && !isHighValue && !(isUserTarget && !isInSysFolder) && !FileHeuristics.IsSuspiciousUserPath(modPath))
                        continue;

                    moduleChecks++;
                    var (trustStatus, signer) = FileTrust.CheckDetailed(modPath);

                    // A. Disk tamper check (digest-mismatch, export forwarding proxy, sibling proxy DLL, metadata mismatch)
                    var diskKey = $"disk|{modPath}";
                    if (seenFindings.Add(diskKey))
                    {
                        var diskTamper = BinaryTamperAnalyzer.InspectDiskBinaryTamper(modPath, trustStatus, signer, ref inspectBudgetRemaining);
                        if (diskTamper is not null)
                        {
                            var safeModName = SafeName(modName) ?? "module.dll";
                            var safeSummary = SafeName($"{safeProc}_{diskTamper.Summary}") ?? "Binary_Tamper";
                            var val = diskTamper.Kind == "dll-hijack-proxy" ? "dll-hijack-proxy" : "signed-binary-patched";
                            var prov = val == "dll-hijack-proxy" ? "windows-dll-integrity-scan" : "windows-binary-integrity-scan";
                            records.Add(new("windows-processes", "collected", val)
                            {
                                Name = safeModName,
                                Sha256 = TryHashSmallFile(modPath),
                                Signature = trustStatus,
                                RelatedName = safeSummary,
                                FullPath = ClipTelemetry(modPath),
                                Provenance = prov
                            });
                            added++;
                            if (added >= 12) break;
                            continue;
                        }
                    }

                    // Skip memory-diff false noise for valid Microsoft-signed Windows system DLLs when no disk tamper exists.
                    if (trustStatus == "trusted-offline" && isInSysFolder && FileTrust.IsMicrosoftSigner(signer))
                        continue;

                    // B. Runtime memory code modification check (detects patched signed EXEs/DLLs in RAM)
                    if (hProc == IntPtr.Zero || baseAddr == IntPtr.Zero || modMemSize <= 0)
                        continue;

                    var shouldDiffMem = isHighValue || isMainExe || HasWritableOrPrivateImagePages(hProc, baseAddr, modMemSize);
                    if (!shouldDiffMem)
                        continue;

                    var memKey = $"mem|{proc.Id}|{modPath}";
                    if (!seenFindings.Add(memKey)) continue;

                    var diskPe = BinaryTamperAnalyzer.ReadDiskPeForMemoryDiff(modPath, ref inspectBudgetRemaining);
                    if (diskPe is null) continue;

                    var (peBytes, textRva, textVSize) = diskPe.Value;
                    var readSize = (int)Math.Min(textVSize, 256u * 1024u);
                    if (readSize < 64) continue;

                    var memAddr = new IntPtr(baseAddr.ToInt64() + textRva);
                    var memBuf = new byte[readSize];
                    if (!ReadProcessMemory(hProc, memAddr, memBuf, readSize, out var bytesRead) || (int)bytesRead < 64)
                        continue;

                    var diff = BinaryTamperAnalyzer.DiffMemoryTextAgainstDisk(peBytes, memBuf.AsSpan(0, (int)bytesRead), textRva);
                    if (diff is not null)
                    {
                        var safeModName = SafeName(modName) ?? "module.dll";
                        var safeRelated = SafeName($"{safeProc}_{diff.Kind}") ?? "Memory_Code_Patch";
                        records.Add(new("windows-processes", "collected", "signed-binary-patched")
                        {
                            Name = safeModName,
                            Sha256 = TryHashSmallFile(modPath),
                            Signature = trustStatus,
                            RelatedName = signer ?? safeRelated,
                            FullPath = ClipTelemetry(modPath),
                            Provenance = "windows-binary-integrity-scan"
                        });
                        added++;
                    }
                }
            }
            finally
            {
                if (hProc != IntPtr.Zero) CloseHandle(hProc);
            }
        }
    }

    private static bool HasWritableOrPrivateImagePages(IntPtr hProc, IntPtr baseAddr, int modMemSize)
    {
        var mbiSize = (UIntPtr)Marshal.SizeOf<MemoryBasicInformation>();
        var cursor = baseAddr.ToInt64();
        var limit = cursor + Math.Min(modMemSize, 16 * 1024 * 1024);

        for (var i = 0; i < 64 && cursor < limit; i++)
        {
            if (VirtualQueryEx(hProc, (IntPtr)cursor, out var mbi, mbiSize) == UIntPtr.Zero)
                break;
            var regionSize = (long)mbi.RegionSize;
            if (regionSize <= 0 || cursor + regionSize <= cursor) break;

            if (mbi.State == MemCommit &&
                mbi.Type == MemImage &&
                mbi.Protect is PageExecuteReadWrite or PageExecuteWriteCopy)
            {
                return true;
            }
            if (mbi.State == MemCommit &&
                mbi.Type == MemImage &&
                mbi.Protect == PageExecuteRead &&
                HasPrivateWorkingSetPages(hProc, mbi.BaseAddress, regionSize))
            {
                return true;
            }
            cursor += regionSize;
        }
        return false;
    }

    private static bool HasPrivateWorkingSetPages(IntPtr hProc, IntPtr regionBase, long regionSize)
    {
        var pageCount = (int)Math.Min(regionSize / 4096, 64);
        if (pageCount <= 0) return false;
        var entries = new PsapiWorkingSetExInformation[pageCount];
        var baseLong = regionBase.ToInt64();
        for (var i = 0; i < pageCount; i++)
            entries[i].VirtualAddress = new IntPtr(baseLong + i * 4096L);

        var cb = pageCount * Marshal.SizeOf<PsapiWorkingSetExInformation>();
        if (!QueryWorkingSetEx(hProc, entries, cb))
            return false;

        for (var i = 0; i < pageCount; i++)
        {
            var attrs = entries[i].VirtualAttributes.Flags;
            var valid = (attrs & 0x1UL) != 0;
            var shared = ((attrs >> 15) & 0x1UL) != 0;
            if (valid && !shared)
                return true;
        }
        return false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PsapiWorkingSetExBlock
    {
        internal ulong Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PsapiWorkingSetExInformation
    {
        internal IntPtr VirtualAddress;
        internal PsapiWorkingSetExBlock VirtualAttributes;
    }

    [DllImport("psapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryWorkingSetEx(
        IntPtr hProcess,
        [In, Out] PsapiWorkingSetExInformation[] pv,
        int cb);
}
