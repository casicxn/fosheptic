using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Fosheptic.Scanner.Analysis;

namespace Fosheptic.Tests;

public sealed class DeepInspectionFeaturesTests
{
    [Fact]
    public void NetworkConnectionMapper_maps_tcp_states_and_reads_live_tables()
    {
        Assert.Equal("LISTEN", NetworkConnectionMapper.MapTcpState(2));
        Assert.Equal("ESTABLISHED", NetworkConnectionMapper.MapTcpState(5));
        Assert.Equal("TIME_WAIT", NetworkConnectionMapper.MapTcpState(11));

        if (!OperatingSystem.IsWindows()) return;

        var live = NetworkConnectionMapper.GetLiveConnections();
        Assert.NotNull(live);
        Assert.Contains(live, c => c.Protocol is "TCP" or "UDP" && c.LocalPort >= 0);
        Assert.All(live, c =>
        {
            Assert.False(string.IsNullOrWhiteSpace(c.Protocol));
            Assert.False(string.IsNullOrWhiteSpace(c.LocalAddress));
            Assert.False(string.IsNullOrWhiteSpace(c.ClassificationLabel));
        });
    }

    [Fact]
    public void MemoryAnomalyScanner_validates_pe_headers_and_scans_safely()
    {
        Assert.False(MemoryAnomalyScanner.HasPeHeaderBytes([]));
        Assert.False(MemoryAnomalyScanner.HasPeHeaderBytes(new byte[64]));

        var validHeader = new byte[256];
        validHeader[0] = (byte)'M';
        validHeader[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(validHeader.AsSpan(0x3C, 4), 0x80);
        validHeader[0x80] = (byte)'P';
        validHeader[0x81] = (byte)'E';
        Assert.True(MemoryAnomalyScanner.HasPeHeaderBytes(validHeader));

        var badOffset = (byte[])validHeader.Clone();
        BinaryPrimitives.WriteInt32LittleEndian(badOffset.AsSpan(0x3C, 4), 4090);
        Assert.False(MemoryAnomalyScanner.HasPeHeaderBytes(badOffset));

        if (!OperatingSystem.IsWindows()) return;

        var findings = MemoryAnomalyScanner.ScanRunningProcesses(TimeSpan.FromMilliseconds(900), maxProcesses: 12, maxFindings: 12);
        Assert.NotNull(findings);
        Assert.Empty(MemoryAnomalyScanner.ScanProcessById(0));
    }

    [Fact]
    public void PeDeepProfiler_parses_pe32plus_imports_imphash_packer_and_risky_flags()
    {
        var crafted = BuildSyntheticPe64WithImports(
            sectionName: ".vmp0",
            dllName: "KERNEL32.dll",
            functionNames: ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]);

        var profile = PeDeepProfiler.AnalyzeBytes(crafted, "synthetic.exe");
        Assert.True(profile.IsValidPe);
        Assert.True(profile.Is64Bit);
        Assert.Equal("x64 (AMD64)", profile.MachineType);
        Assert.Equal("VMProtect", profile.DetectedCompilerOrPacker);
        Assert.Contains("KERNEL32.dll", profile.ImportedDlls);
        Assert.Equal(3, profile.ImportedFunctionCount);

        var expectedImphash = Convert.ToHexStringLower(
            MD5.HashData(Encoding.ASCII.GetBytes("kernel32.virtualallocex,kernel32.writeprocessmemory,kernel32.createremotethread")));
        Assert.Equal(expectedImphash, profile.Imphash);

        Assert.Contains(profile.RiskyImportFlags, f => f.Category == "Process Injection" && f.Severity == "high");
    }

    [Fact]
    public void PeDeepProfiler_handles_malformed_and_real_windows_files_safely()
    {
        var empty = PeDeepProfiler.AnalyzeBytes([], "empty.bin");
        Assert.False(empty.IsValidPe);

        var truncated = new byte[120];
        truncated[0] = (byte)'M';
        truncated[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(truncated.AsSpan(0x3C, 4), 999999);
        Assert.False(PeDeepProfiler.AnalyzeBytes(truncated, "bad.exe").IsValidPe);

        Assert.Equal(0.0, PeDeepProfiler.ComputeShannonEntropy(new byte[512]), 3);
        var uniformBytes = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        Assert.Equal(8.0, PeDeepProfiler.ComputeShannonEntropy(uniformBytes), 2);

        var missing = PeDeepProfiler.AnalyzeFile(Path.Combine(Path.GetTempPath(), $"missing-{Guid.NewGuid():N}.exe"));
        Assert.False(missing.IsValidPe);
        Assert.False(string.IsNullOrWhiteSpace(missing.Error));

        if (!OperatingSystem.IsWindows()) return;

        var notepadPath = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        if (File.Exists(notepadPath))
        {
            var realProfile = PeDeepProfiler.AnalyzeFile(notepadPath);
            Assert.True(realProfile.IsValidPe);
            Assert.NotEmpty(realProfile.Sections);
            Assert.True(realProfile.MaxSectionEntropy > 0);
        }
    }

    [Fact]
    public void KernelDriverAuditor_normalizes_paths_matches_byovd_and_avoids_windows_false_positives()
    {
        var dosMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [@"\Device\HarddiskVolume3"] = "C:"
        };
        Assert.Equal(
            @"C:\Windows\System32\drivers\tcpip.sys",
            KernelDriverAuditor.NormalizeKernelDriverPath(@"\SystemRoot\System32\drivers\tcpip.sys", @"C:\Windows", dosMap));
        Assert.Equal(
            @"C:\Windows\System32\drivers\nvlddmkm.sys",
            KernelDriverAuditor.NormalizeKernelDriverPath(@"\??\C:\Windows\System32\drivers\nvlddmkm.sys", @"C:\Windows", dosMap));
        Assert.Equal(
            @"C:\Windows\System32\drivers\disk.sys",
            KernelDriverAuditor.NormalizeKernelDriverPath(@"\Device\HarddiskVolume3\Windows\System32\drivers\disk.sys", @"C:\Windows", dosMap));

        var (byName, nameReason) = KernelDriverAuditor.MatchByovdBlocklist("RTCore64.sys", null);
        Assert.True(byName);
        Assert.Contains("RTCore64", nameReason, StringComparison.OrdinalIgnoreCase);

        var (byHash, hashReason) = KernelDriverAuditor.MatchByovdBlocklist("renamed.sys", "01AA278B07B58DC46C84BD0B1B5C8E9EE4E62EA0BF7A695862444AF32E87F1FD");
        Assert.True(byHash);
        Assert.Contains("SHA-256", hashReason, StringComparison.OrdinalIgnoreCase);

        var (cleanMatch, _) = KernelDriverAuditor.MatchByovdBlocklist("tcpip.sys", "0000000000000000000000000000000000000000000000000000000000000000");
        Assert.False(cleanMatch);

        if (!OperatingSystem.IsWindows()) return;

        var liveDrivers = KernelDriverAuditor.AuditLoadedDrivers();
        Assert.NotEmpty(liveDrivers);
        Assert.DoesNotContain(liveDrivers, d => d.IsWindowsSigned && d.Classification == FileClassification.Suspicious);
    }

    [Fact]
    public void ProcessTreeAndLockAnalyzer_builds_cycle_safe_trees_and_detects_file_locks()
    {
        var flat = new List<(int Pid, int ParentPid, string Name, string ExecutablePath)>
        {
            (100, 4, "explorer.exe", @"C:\Windows\explorer.exe"),
            (200, 100, "code.exe", @"C:\Users\dev\AppData\Local\Programs\Code.exe"),
            (300, 9999, "orphan.exe", @"C:\Temp\orphan.exe"),
            (400, 401, "cycleA.exe", ""),
            (401, 400, "cycleB.exe", "")
        };

        var roots = ProcessTreeAndLockAnalyzer.BuildTreeFromFlatList(flat);
        var explorer = Assert.Single(roots, r => r.Pid == 100);
        Assert.Equal(FileClassification.WindowsOS, explorer.Classification);
        Assert.Single(explorer.Children, c => c.Pid == 200);
        Assert.Contains(roots, r => r.Pid == 300);
        Assert.Contains(roots, r => r.Pid == 400 || r.Pid == 401);

        if (!OperatingSystem.IsWindows()) return;

        var liveTree = ProcessTreeAndLockAnalyzer.BuildProcessTree();
        Assert.NotEmpty(liveTree);
        Assert.True(ContainsPid(liveTree, Environment.ProcessId));

        var tempFile = Path.Combine(Path.GetTempPath(), $"fosheptic-lock-{Guid.NewGuid():N}.tmp");
        try
        {
            using (var locked = new FileStream(tempFile, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
            {
                locked.WriteByte(42);
                locked.Flush();
                var lockers = ProcessTreeAndLockAnalyzer.FindLockingProcesses(tempFile);
                Assert.Contains(lockers, l => l.Pid == Environment.ProcessId);
            }

            var unlocked = ProcessTreeAndLockAnalyzer.FindLockingProcesses(tempFile);
            Assert.DoesNotContain(unlocked, l => l.Pid == Environment.ProcessId);
        }
        finally
        {
            try { File.Delete(tempFile); } catch { }
        }
    }

    private static bool ContainsPid(IReadOnlyList<ProcessNode> nodes, int targetPid)
    {
        foreach (var node in nodes)
        {
            if (node.Pid == targetPid || ContainsPid(node.Children, targetPid))
                return true;
        }
        return false;
    }

    private static byte[] BuildSyntheticPe64WithImports(string sectionName, string dllName, string[] functionNames)
    {
        // Minimal valid PE32+ image mapped 1:1 with file offset == RVA in single section starting at 0x200.
        const int eLfanew = 0x80;
        const int optSize = 240; // PE32+ standard optional header (112) + 16*8 data directories (128)
        const int secHeaderOff = eLfanew + 4 + 20 + optSize; // 0x188
        const int secRawOffset = 0x200;
        const int imageSize = 0x1000;

        var buf = new byte[imageSize];
        buf[0] = (byte)'M';
        buf[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(0x3C, 4), eLfanew);

        buf[eLfanew] = (byte)'P';
        buf[eLfanew + 1] = (byte)'E';

        var coff = eLfanew + 4;
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(coff, 2), 0x8664); // AMD64
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(coff + 2, 2), 1);  // 1 section
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(coff + 4, 4), 1700000000);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(coff + 16, 2), optSize);

        var opt = coff + 20;
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(opt, 2), 0x20B); // PE32+
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(opt + 108, 4), 16); // NumberOfRvaAndSizes

        // Import Directory RVA (index 1 at opt + 112 + 8)
        const uint importDirRva = 0x200;
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(opt + 112 + 8, 4), importDirRva);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(opt + 112 + 12, 4), 40);

        // Section Header at 0x188
        var nameBytes = Encoding.ASCII.GetBytes(sectionName);
        nameBytes.AsSpan(0, Math.Min(8, nameBytes.Length)).CopyTo(buf.AsSpan(secHeaderOff, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(secHeaderOff + 8, 4), 0xE00);  // VirtualSize
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(secHeaderOff + 12, 4), secRawOffset); // VirtualAddress
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(secHeaderOff + 16, 4), 0xE00); // SizeOfRawData
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(secHeaderOff + 20, 4), secRawOffset); // PointerToRawData
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(secHeaderOff + 36, 4), 0xE0000020); // R|W|X

        // Layout inside section:
        // 0x200: 1 IMAGE_IMPORT_DESCRIPTOR (20 bytes) + 20 bytes null terminator
        // 0x240: ILT (64-bit entries: functionNames.Length + 1 null)
        // 0x300: DLL name ASCIIZ
        // 0x340+: Hint(2 bytes) + FunctionName ASCIIZ entries
        const uint iltOffset = 0x240;
        const uint dllNameOffset = 0x300;
        var cursor = 0x340;

        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan((int)importDirRva, 4), iltOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan((int)importDirRva + 12, 4), dllNameOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan((int)importDirRva + 16, 4), iltOffset);

        Encoding.ASCII.GetBytes(dllName + "\0").CopyTo(buf.AsSpan((int)dllNameOffset));

        for (var i = 0; i < functionNames.Length; i++)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan((int)iltOffset + i * 8, 8), (ulong)cursor);
            cursor += 2; // Hint
            var fnBytes = Encoding.ASCII.GetBytes(functionNames[i] + "\0");
            fnBytes.CopyTo(buf.AsSpan(cursor));
            cursor += fnBytes.Length;
        }

        return buf;
    }

    [Fact]
    public void MemoryAnomalyScanner_filters_jit_overlays_and_signed_processes_but_keeps_unknown_unsigned_rwx()
    {
        foreach (var host in new[]
        {
            "msedgewebview2", "chrome", "msedge", "firefox", "brave",
            "discord", "NVIDIA Overlay", "radeonsoftware", "obs64",
            "steamwebhelper", "electron", "code", "devenv", "node", "dotnet", "spotify", "fosheptic"
        })
        {
            Assert.True(MemoryAnomalyScanner.IsKnownJitOrRuntimeHost(host), $"Expected known JIT/runtime/overlay host: {host}");
        }

        Assert.False(MemoryAnomalyScanner.ShouldFlagPrivateRwxRegion(
            FileClassification.TrustedThirdParty, "custom_vendor_app", @"C:\Program Files\Vendor\custom_vendor_app.exe"));
        Assert.False(MemoryAnomalyScanner.ShouldFlagPrivateRwxRegion(
            FileClassification.WindowsOS, "svchost", @"C:\Windows\System32\svchost.exe"));
        Assert.False(MemoryAnomalyScanner.ShouldFlagPrivateRwxRegion(
            FileClassification.UnsignedSoftware, "msedgewebview2", @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe"));

        // Unsigned staging binary masquerading a JIT name or unknown unsigned process should still be checked.
        Assert.True(MemoryAnomalyScanner.ShouldFlagPrivateRwxRegion(
            FileClassification.UnsignedSoftware, "discord", @"C:\Users\u\AppData\Local\Temp\discord.exe"));
        Assert.True(MemoryAnomalyScanner.ShouldFlagPrivateRwxRegion(
            FileClassification.UnsignedSoftware, "unknown_loader", @"C:\Users\u\Downloads\unknown_loader.exe"));
    }
}
