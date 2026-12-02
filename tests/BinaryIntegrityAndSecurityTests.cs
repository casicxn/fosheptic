using System.Buffers.Binary;
using System.Text;
using Fosheptic.Scanner;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Wire;

namespace Fosheptic.Tests;

public sealed class BinaryIntegrityAndSecurityTests
{

    [Fact]
    public void Lnk_target_parser_distinguishes_fixed_and_removable_volume_drive_types()
    {
        var fixedArchiveLnk = BuildSyntheticLnk(@"D:\Downloads\pack.rar", driveType: 3);
        var (fixedPath, fixedDriveType) = LnkTargetParser.Parse(fixedArchiveLnk);
        Assert.Equal(@"D:\Downloads\pack.rar", fixedPath);
        Assert.Equal(3u, fixedDriveType);

        var usbExeLnk = BuildSyntheticLnk(@"E:\loader.exe", driveType: 2);
        var (usbPath, usbDriveType) = LnkTargetParser.Parse(usbExeLnk);
        Assert.Equal(@"E:\loader.exe", usbPath);
        Assert.Equal(2u, usbDriveType);
    }

    [Fact]
    public void Binary_tamper_analyzer_detects_disk_digest_proxy_forwarding_identity_spoof_and_rwx()
    {
        var cleanPe = BuildSyntheticPe64();
        var digestMismatch = BinaryTamperAnalyzer.InspectPeBytesForTamper(
            cleanPe, "spotify.dll", "digest-mismatch", "Spotify AB");
        Assert.NotNull(digestMismatch);
        Assert.Equal("signed-binary-patched", digestMismatch.Kind);
        Assert.Equal("Disk_Digest_Mismatch", digestMismatch.Summary);

        var siblingProxy = BinaryTamperAnalyzer.InspectPeBytesForTamper(
            cleanPe, "spotify.dll", "unsigned", null,
            hasSiblingProxy: true, siblingProxyName: "spotify_orig.dll");
        Assert.NotNull(siblingProxy);
        Assert.Equal("dll-hijack-proxy", siblingProxy.Kind);
        Assert.Equal("Sibling_Proxy_DLL", siblingProxy.Summary);

        var forwardingPe = BuildSyntheticPe64(forwardTarget: "spotify_orig.CreateCore");
        var forwardingFinding = BinaryTamperAnalyzer.InspectPeBytesForTamper(
            forwardingPe, "spotify.dll", "trusted-offline", "ThirdParty Signer");
        Assert.NotNull(forwardingFinding);
        Assert.Equal("dll-hijack-proxy", forwardingFinding.Kind);
        Assert.Equal("PE_Export_Forwarding", forwardingFinding.Summary);

        var spoofedIdentity = BinaryTamperAnalyzer.InspectPeBytesForTamper(
            cleanPe, "spotify.dll", "unsigned", null,
            originalFilename: "untrusted_loader.dll", companyName: "Unknown Org");
        Assert.NotNull(spoofedIdentity);
        Assert.Equal("dll-hijack-proxy", spoofedIdentity.Kind);
        Assert.Equal("Version_Identity_Mismatch", spoofedIdentity.Summary);

        var rwxPe = BuildSyntheticPe64(textCharacteristics: 0xE0000020u);
        var rwxFinding = BinaryTamperAnalyzer.InspectPeBytesForTamper(
            rwxPe, "spotify.dll", "unsigned", null);
        Assert.NotNull(rwxFinding);
        Assert.Equal("signed-binary-patched", rwxFinding.Kind);
        Assert.Equal("RWX_Section_Tamper", rwxFinding.Summary);
    }

    [Fact]
    public void Memory_text_diff_masks_aslr_relocations_and_flags_inline_hook()
    {
        var diskPe = BuildSyntheticPe64();
        var memText = new byte[0x200];
        Array.Copy(diskPe, 0x400, memText, 0, 0x200);

        // Mutate the 8-byte relocated slot covered by .reloc (RVA 0x1010 -> offset 0x10..0x18).
        for (var i = 0x10; i < 0x18; i++) memText[i] ^= 0x5A;
        Assert.Null(BinaryTamperAnalyzer.DiffMemoryTextAgainstDisk(diskPe, memText, textVirtualRva: 0x1000u, imageBaseDelta: 0x10000));

        // Patch an E9 relative JMP inline hook at function start (RVA 0x1000 -> offset 0).
        memText[0] = 0xE9;
        memText[1] = 0x11;
        memText[2] = 0x22;
        memText[3] = 0x33;
        memText[4] = 0x00;

        var diff = BinaryTamperAnalyzer.DiffMemoryTextAgainstDisk(diskPe, memText, textVirtualRva: 0x1000u, imageBaseDelta: 0x10000);
        Assert.NotNull(diff);
        Assert.Equal("InlineHook", diff.Kind);
        Assert.Equal(0x1000u, diff.FirstRva);
        Assert.Equal(5, diff.ModifiedBytes);
        Assert.Contains("CreateCore", diff.Detail);
        Assert.Contains("E9", diff.Detail);
    }

    [Fact]
    public void Report_validator_and_evidence_analysis_accept_binary_integrity_and_usn_dll_events()
    {
        var now = DateTimeOffset.UtcNow;
        var past = now.AddMinutes(-2);
        var sha = new string('d', 64);

        Evidence[] evidence =
        [
            new("windows-processes", "collected", "signed-binary-patched")
            {
                Name = "spotify.dll",
                Provenance = "windows-binary-integrity-scan",
                ObservedAt = past,
                RelatedName = "InlineHook",
                FullPath = @"C:\Users\player\AppData\Roaming\Spotify\spotify.dll [InlineHook @ CreateCore (RVA 0x1000, 5B/1 region): disk=[48 83 EC 28 33] -> mem=[E9 11 22 33 00]]",
                Sha256 = sha
            },
            new("user-files", "collected", "dll-hijack-proxy")
            {
                Name = "d3d11.dll",
                Provenance = "user-profile-scan",
                ObservedAt = past,
                SizeBytes = 65536,
                Sha256 = sha,
                Signature = "unsigned",
                RelatedName = "PE_Export_Forwarding",
                FullPath = @"C:\Apps\Sample\d3d11.dll [PE Export Forwarding (3 forwards -> d3d11_orig)]",
                LocationClass = "user-profile"
            },
            new("windows-usn", "collected", "file-modified")
            {
                Name = "version.dll",
                Provenance = "windows-usn-journal",
                ObservedAt = past,
                RelatedName = "overwritten"
            }
        ];

        var report = new ScanReport(2, Scope.Version, past, now, evidence)
        {
            Findings = [],
            Collectors = Scope.ExtendedCollectors.Select(id =>
                new CollectorResult(id, evidence.Any(e => e.Source == id) ? "collected" : "absent",
                    evidence.Count(e => e.Source == id), null)).ToArray()
        };

        var analysis = EvidenceAnalysis.Create(report);
        Assert.Equal("review_required", analysis.Overall);
        Assert.Contains(analysis.Indicators, i => i.Code == "signed-binary-patched" && i.Severity == "review");
        Assert.Contains(analysis.Indicators, i => i.Code == "dll-hijack-proxy" && i.Severity == "review");
        Assert.Contains(analysis.Indicators, i => i.Code == "usn-dll-modified" && i.Severity == "review");
    }

    private static byte[] BuildSyntheticLnk(string targetPath, uint driveType)
    {
        var pathBytes = Encoding.ASCII.GetBytes(targetPath);
        var infoSize = 28 + 16 + pathBytes.Length + 1;
        var buf = new byte[76 + infoSize];

        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0, 4), 0x4C);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x14, 4), 0x02); // HasLinkInfo

        var pos = 76;
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(pos, 4), (uint)infoSize);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(pos + 4, 4), 28);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(pos + 8, 4), 0x01); // VolumeIDAndLocalBasePath
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(pos + 12, 4), 28); // VolumeIDOffset
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(pos + 16, 4), 44); // LocalBasePathOffset
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(pos + 24, 4), (uint)(44 + pathBytes.Length)); // Suffix -> ""

        var vol = pos + 28;
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(vol, 4), 16);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(vol + 4, 4), driveType);

        Buffer.BlockCopy(pathBytes, 0, buf, pos + 44, pathBytes.Length);
        return buf;
    }

    private static byte[] BuildSyntheticPe64(string? forwardTarget = null, uint textCharacteristics = 0x60000020u)
    {
        var pe = new byte[0xC00];
        pe[0] = (byte)'M';
        pe[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(pe.AsSpan(0x3C, 4), 0x80);

        pe[0x80] = (byte)'P';
        pe[0x81] = (byte)'E';

        var coff = 0x84;
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(coff + 2, 2), 3); // NumberOfSections
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(coff + 16, 2), 0xF0); // SizeOfOptionalHeader

        var opt = 0x98;
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(opt, 2), 0x20B); // PE32+
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(opt + 108, 4), 16); // NumberOfRvaAndSizes

        var dirs = opt + 112;
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(dirs, 4), 0x2000); // Export RVA
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(dirs + 4, 4), 0x100);
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(dirs + 5 * 8, 4), 0x3000); // Reloc RVA
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(dirs + 5 * 8 + 4, 4), 0x0C);

        var sec = opt + 0xF0;
        WriteSection(pe, sec, ".text", 0x200, 0x1000, 0x200, 0x400, textCharacteristics);
        WriteSection(pe, sec + 40, ".rdata", 0x200, 0x2000, 0x200, 0x600, 0x40000040u);
        WriteSection(pe, sec + 80, ".reloc", 0x200, 0x3000, 0x200, 0x800, 0x42000040u);

        // Baseline machine bytes inside .text
        pe[0x400] = 0x48; pe[0x401] = 0x83; pe[0x402] = 0xEC; pe[0x403] = 0x28; pe[0x404] = 0x33;

        // Export directory at 0x600 (RVA 0x2000)
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(0x600 + 20, 4), 1); // NumberOfFunctions
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(0x600 + 24, 4), 1); // NumberOfNames
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(0x600 + 28, 4), 0x2040); // AddressOfFunctions
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(0x600 + 32, 4), 0x2044); // AddressOfNames
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(0x600 + 36, 4), 0x2048); // AddressOfNameOrdinals

        if (forwardTarget is not null)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(0x640, 4), 0x2060);
            var fwdBytes = Encoding.ASCII.GetBytes(forwardTarget);
            Buffer.BlockCopy(fwdBytes, 0, pe, 0x660, fwdBytes.Length);
        }
        else
        {
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(0x640, 4), 0x1000);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(0x644, 4), 0x2060);
            var nameBytes = Encoding.ASCII.GetBytes("CreateCore");
            Buffer.BlockCopy(nameBytes, 0, pe, 0x660, nameBytes.Length);
        }

        // Base relocation block at 0x800 (RVA 0x3000): DIR64 at RVA 0x1010
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(0x800, 4), 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(0x804, 4), 12);
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(0x808, 2), (ushort)((10 << 12) | 0x0010));
        return pe;
    }

    [Fact]
    public void Binary_tamper_analyzer_guards_malformed_pe_reloc_overflow_and_classifies_module_stomp()
    {
        // 1. Malformed PointerToRawData = 0xFFFFFFFFu must never throw ArgumentOutOfRangeException
        var badPtrPe = BuildSyntheticPe64();
        var optOff = 0x98;
        var sec0 = optOff + 0xF0;
        BinaryPrimitives.WriteUInt32LittleEndian(badPtrPe.AsSpan(sec0 + 20, 4), 0xFFFFFFFFu);
        var mem = new byte[0x200];
        Assert.Null(BinaryTamperAnalyzer.DiffMemoryTextAgainstDisk(badPtrPe, mem, textVirtualRva: 0x1000u));

        // 2. Malformed .reloc blockSize = 0x7FFFFFFFu must never overflow into OOB Slice
        var badRelocPe = BuildSyntheticPe64();
        BinaryPrimitives.WriteUInt32LittleEndian(badRelocPe.AsSpan(0x804, 4), 0x7FFFFFFFu);
        var modifiedMem = new byte[0x200];
        Array.Copy(badRelocPe, 0x400, modifiedMem, 0, 0x200);
        modifiedMem[0x20] = 0xCC; // INT3 patch outside .reloc mask
        var safeDiff = BinaryTamperAnalyzer.DiffMemoryTextAgainstDisk(badRelocPe, modifiedMem, textVirtualRva: 0x1000u);
        Assert.NotNull(safeDiff);
        Assert.Equal("InlineHook", safeDiff.Kind);

        // 3. Large contiguous 80-byte code overwrite must classify as ModuleStomp, not InlineHook
        var cleanPe = BuildSyntheticPe64();
        var stompMem = new byte[0x200];
        Array.Copy(cleanPe, 0x400, stompMem, 0, 0x200);
        for (var i = 0x40; i < 0x90; i++) stompMem[i] = 0x90; // 80 contiguous NOP bytes
        var stompDiff = BinaryTamperAnalyzer.DiffMemoryTextAgainstDisk(cleanPe, stompMem, textVirtualRva: 0x1000u);
        Assert.NotNull(stompDiff);
        Assert.Equal("ModuleStomp", stompDiff.Kind);
        Assert.Equal(80, stompDiff.ModifiedBytes);
    }

    [Fact]
    public void Lnk_network_link_and_catalog_signed_system32_dlls_are_classified_without_false_positives()
    {
        // Network LNK (CommonNetworkRelativeLink = 0x02, no local VolumeID) -> DRIVE_REMOTE (4), no fallback WorkingDir leak
        var netLnk = new byte[160];
        BinaryPrimitives.WriteUInt32LittleEndian(netLnk.AsSpan(0, 4), 0x4C);
        BinaryPrimitives.WriteUInt32LittleEndian(netLnk.AsSpan(0x14, 4), 0x02); // HasLinkInfo
        BinaryPrimitives.WriteUInt32LittleEndian(netLnk.AsSpan(76, 4), 32); // LinkInfoSize
        BinaryPrimitives.WriteUInt32LittleEndian(netLnk.AsSpan(80, 4), 28); // LinkInfoHeaderSize
        BinaryPrimitives.WriteUInt32LittleEndian(netLnk.AsSpan(84, 4), 0x02); // CommonNetworkRelativeLinkOnly
        var fakeIcon = Encoding.ASCII.GetBytes(@"D:\Icons\app.ico");
        Buffer.BlockCopy(fakeIcon, 0, netLnk, 120, fakeIcon.Length);

        var (netPath, netType) = LnkTargetParser.Parse(netLnk);
        Assert.Null(netPath);
        Assert.Equal(4u, netType);

        if (OperatingSystem.IsWindows())
        {
            var versionDll = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "version.dll");
            if (File.Exists(versionDll))
            {
                var (status, _) = FileTrust.CheckDetailed(versionDll);
                Assert.Equal("trusted-offline", status);
                long budget = 4 * 1024 * 1024;
                Assert.Null(BinaryTamperAnalyzer.InspectDiskBinaryTamper(versionDll, status, null, ref budget));
            }
        }
    }

    private static void WriteSection(byte[] pe, int off, string name, uint vSize, uint vAddr, uint rSize, uint rPtr, uint characteristics)
    {
        var bytes = Encoding.ASCII.GetBytes(name);
        Buffer.BlockCopy(bytes, 0, pe, off, Math.Min(bytes.Length, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(off + 8, 4), vSize);
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(off + 12, 4), vAddr);
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(off + 16, 4), rSize);
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(off + 20, 4), rPtr);
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(off + 36, 4), characteristics);
    }
}
