using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;

namespace Fosheptic.Scanner;

internal sealed record DiskTamperFinding(string Kind, string Summary, string Detail);

internal sealed record MemoryPatchDiff(int ModifiedBytes, int PatchRegionCount, uint FirstRva, string Kind, string Detail);

internal static class BinaryTamperAnalyzer
{
    internal const int MaxDiskPeReadBytes = 4 * 1024 * 1024;

    private static readonly HashSet<string> HighValueProxyDllNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "spotify.dll", "d3d11.dll", "dxgi.dll", "dinput8.dll", "version.dll",
        "winmm.dll", "winhttp.dll", "dbghelp.dll", "msimg32.dll", "xinput1_3.dll",
        "xinput1_4.dll", "libcef.dll", "chrome_elf.dll", "discord_voice.node",
        "bink2w64.dll", "gfsdk_txaa.win64.dll", "uxtheme.dll", "dwmapi.dll", "wtsapi32.dll"
    };

    private static readonly (string DllName, string ExpectedOriginalStem, string? ExpectedVendorToken)[] IdentityExpectations =
    [
        ("spotify.dll", "spotify", "spotify"),
        ("d3d11.dll", "d3d11", "microsoft"),
        ("dxgi.dll", "dxgi", "microsoft"),
        ("dinput8.dll", "dinput8", "microsoft"),
        ("version.dll", "version", "microsoft"),
        ("winmm.dll", "winmm", "microsoft"),
        ("winhttp.dll", "winhttp", "microsoft"),
        ("dbghelp.dll", "dbghelp", "microsoft"),
        ("msimg32.dll", "msimg32", "microsoft"),
        ("libcef.dll", "libcef", null),
        ("chrome_elf.dll", "chrome_elf", null)
    ];

    internal static DiskTamperFinding? InspectDiskBinaryTamper(string path, string trustStatus, string? signer, ref long budgetRemaining)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0 || info.Length < 0x80)
                return null;

            var fileName = info.Name;
            var dir = info.DirectoryName;
            string? siblingProxy = null;
            if (!string.IsNullOrEmpty(dir))
            {
                var stem = Path.GetFileNameWithoutExtension(fileName);
                var ext = Path.GetExtension(fileName);
                foreach (var suffix in new[] { "_orig", ".orig", "_bak", "_real", "_original" })
                {
                    var candidate = Path.Combine(dir, stem + suffix + ext);
                    if (File.Exists(candidate))
                    {
                        siblingProxy = Path.GetFileName(candidate);
                        break;
                    }
                }
            }

            if (budgetRemaining < 512)
            {
                if (trustStatus == "digest-mismatch")
                {
                    return new DiskTamperFinding(
                        "signed-binary-patched",
                        "Disk_Digest_Mismatch",
                        string.Create(CultureInfo.InvariantCulture,
                            $"Authenticode digest-mismatch (imzali dosya diskte degistirilmis{(signer is not null ? ", imzalayan: " + signer : "")}, {info.Length}B)"));
                }
                return null;
            }

            if (!TryReadCompactPe(path, info.Length, ref budgetRemaining, out var buf, out var originalOverlayBytes))
            {
                if (trustStatus == "digest-mismatch")
                {
                    return new DiskTamperFinding(
                        "signed-binary-patched",
                        "Disk_Digest_Mismatch",
                        $"Authenticode imza ozeti uyusmuyor — imzali ikili dosya diskte degistirilmis ({info.Length}B{(signer is not null ? ", Imzalayan: " + signer : "")})");
                }
                return null;
            }

            string? origFilename = null;
            string? companyName = null;
            if (HighValueProxyDllNames.Contains(fileName))
            {
                try
                {
                    var ver = FileVersionInfo.GetVersionInfo(path);
                    origFilename = CleanMeta(ver.OriginalFilename);
                    companyName = CleanMeta(ver.CompanyName);
                }
                catch { }
            }

            return InspectPeBytesForTamper(
                buf,
                fileName,
                trustStatus,
                signer,
                hasSiblingProxy: siblingProxy is not null,
                siblingProxyName: siblingProxy,
                actualFileSize: info.Length,
                originalFilename: origFilename,
                companyName: companyName,
                precomputedOverlayBytes: originalOverlayBytes);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            return null;
        }
    }

    internal static DiskTamperFinding? InspectPeBytesForTamper(
        ReadOnlySpan<byte> data,
        string fileName,
        string trustStatus,
        string? signer,
        bool hasSiblingProxy = false,
        string? siblingProxyName = null,
        long actualFileSize = -1,
        string? originalFilename = null,
        string? companyName = null,
        long? precomputedOverlayBytes = null)
    {
        var effectiveSize = actualFileSize > 0 ? actualFileSize : data.Length;
        var sigSuffix = signer is not null ? $", Imzalayan: {signer}" : "";
        var parsed = TryParsePeHeaders(data, out var pe);

        // Always surface confirmed digest mismatch or sibling proxy DLL even if PE headers were intentionally corrupted.
        if (trustStatus == "digest-mismatch")
        {
            var rwxNote = parsed && HasWritableExecutableSection(data, pe, out var rwxSec) ? $", RWX bolum: {rwxSec}" : "";
            var overlayVal = precomputedOverlayBytes ?? (parsed ? ComputePeOverlayBytes(data, pe, effectiveSize) : 0);
            var overlayNote = overlayVal > 0 ? $", PE overlay: +{overlayVal}B" : "";
            return new DiskTamperFinding(
                "signed-binary-patched",
                "Disk_Digest_Mismatch",
                $"Authenticode imza ozeti uyusmuyor — imzali ikili dosya diskte degistirilmis ({effectiveSize}B{sigSuffix}{rwxNote}{overlayNote})");
        }

        var isUntrusted = trustStatus != "trusted-offline";
        if (hasSiblingProxy)
        {
            return new DiskTamperFinding(
                "dll-hijack-proxy",
                "Sibling_Proxy_DLL",
                $"DLL hijacking / proxy ikizi tespit edildi: yaninda {siblingProxyName} mevcut ({trustStatus}{sigSuffix})");
        }

        if (!parsed)
            return null;

        var overlayBytes = precomputedOverlayBytes ?? ComputePeOverlayBytes(data, pe, effectiveSize);

        // 3. PE Export Forwarding (classic proxy/shim DLL forwarding exports to *_orig or another DLL)
        if (TryInspectExportForwarders(data, pe, out var forwardedCount, out var sampleTargets, out var suspiciousForwarder))
        {
            if (isUntrusted || suspiciousForwarder)
            {
                return new DiskTamperFinding(
                    "dll-hijack-proxy",
                    "PE_Export_Forwarding",
                    $"PE Export Forwarding ({forwardedCount} yonlendirme -> {string.Join(", ", sampleTargets)}; {trustStatus}{sigSuffix})");
            }
        }

        // 4. Version metadata identity spoof / mismatch on high-value system/app DLL names
        foreach (var (targetDll, expectedStem, expectedVendor) in IdentityExpectations)
        {
            if (!fileName.Equals(targetDll, StringComparison.OrdinalIgnoreCase)) continue;
            var origStemMismatch = !string.IsNullOrWhiteSpace(originalFilename) &&
                !Path.GetFileNameWithoutExtension(originalFilename).StartsWith(expectedStem, StringComparison.OrdinalIgnoreCase);
            var companyMismatch = expectedVendor is not null && !string.IsNullOrWhiteSpace(companyName) &&
                !companyName.Contains(expectedVendor, StringComparison.OrdinalIgnoreCase);
            if (isUntrusted && (origStemMismatch || companyMismatch || overlayBytes > 16384))
            {
                var detailParts = new List<string> { $"Imza: {trustStatus}{sigSuffix}" };
                if (!string.IsNullOrWhiteSpace(originalFilename)) detailParts.Add($"OriginalFilename={originalFilename}");
                if (!string.IsNullOrWhiteSpace(companyName)) detailParts.Add($"Company={companyName}");
                if (overlayBytes > 0) detailParts.Add($"Overlay=+{overlayBytes}B");
                return new DiskTamperFinding(
                    "dll-hijack-proxy",
                    "Version_Identity_Mismatch",
                    $"Hedef DLL taklidi ({targetDll} beklenen disi metadata/imza: {string.Join(", ", detailParts)})");
            }
        }

        // 5. Writable + Executable section on untrusted DLL/EXE
        if (isUntrusted && HasWritableExecutableSection(data, pe, out var rwxSectionName) && HighValueProxyDllNames.Contains(fileName))
        {
            return new DiskTamperFinding(
                "signed-binary-patched",
                "RWX_Section_Tamper",
                $"Yuksek hedefli ikili dosyada RWX bolumu ({rwxSectionName}) ve {trustStatus} durumu ({effectiveSize}B)");
        }

        return null;
    }

    internal static (byte[] PeBytes, uint TextVirtualRva, uint TextVirtualSize)? ReadDiskPeForMemoryDiff(string path, ref long budgetRemaining)
    {
        if (budgetRemaining < 512) return null;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0 || info.Length < 0x200)
                return null;

            if (!TryReadCompactPe(path, info.Length, ref budgetRemaining, out var buf, out _) || buf.Length < 0x200)
                return null;

            if (!TryGetPrimaryCodeSection(buf, out var textRva, out var textVSize))
                return null;
            return (buf, textRva, textVSize);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            return null;
        }
    }

    private static bool TryReadCompactPe(
        string path,
        long fileLength,
        ref long budgetRemaining,
        out byte[] peBytes,
        out long originalOverlayBytes)
    {
        peBytes = [];
        originalOverlayBytes = 0;
        if (budgetRemaining < 0x80) return false;

        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536);

        // Fast path for binaries <= 4 MB that fit inside remaining scan budget.
        if (fileLength <= MaxDiskPeReadBytes && fileLength <= budgetRemaining)
        {
            var toRead = (int)fileLength;
            var fullBuf = new byte[toRead];
            var total = ReadExactUpTo(fs, fullBuf, 0, toRead);
            budgetRemaining = Math.Max(0, budgetRemaining - total);
            if (total < 0x80) return false;
            if (total < fullBuf.Length) fullBuf = fullBuf[..total];
            if (TryParsePeHeaders(fullBuf, out var fullPe))
                originalOverlayBytes = ComputePeOverlayBytes(fullBuf, fullPe, fileLength);
            peBytes = fullBuf;
            return true;
        }

        // Large PE path (> 4 MB e.g. libcef.dll, Spotify.exe): read headers first, then seek directly to needed sections.
        var headerLen = (int)Math.Min(Math.Min(fileLength, 65536), budgetRemaining);
        var hdr = new byte[headerLen];
        var hdrRead = ReadExactUpTo(fs, hdr, 0, headerLen);
        budgetRemaining = Math.Max(0, budgetRemaining - hdrRead);
        if (hdrRead < 0x80 || !TryParsePeHeaders(hdr.AsSpan(0, hdrRead), out var pe))
            return false;

        originalOverlayBytes = ComputePeOverlayBytes(hdr.AsSpan(0, hdrRead), pe, fileLength);
        var tableEnd = pe.SectionTableOffset + pe.SectionCount * 40;
        if (tableEnd > hdrRead) return false;

        var (expRva, _) = ReadDataDirectory(hdr.AsSpan(0, hdrRead), pe, 0);
        var (relocRva, _) = ReadDataDirectory(hdr.AsSpan(0, hdrRead), pe, 5);
        var sectionCaps = new Dictionary<int, int>();

        var foundCode = false;
        for (var i = 0; i < pe.SectionCount; i++)
        {
            var off = pe.SectionTableOffset + i * 40;
            var secName = Encoding.ASCII.GetString(hdr, off, 8).TrimEnd('\0', ' ');
            var vSize = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(off + 8, 4));
            var vAddr = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(off + 12, 4));
            var rSize = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(off + 16, 4));
            var ch = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(off + 36, 4));
            var spanSize = Math.Max(vSize, rSize);

            if (!foundCode && (secName.Equals(".text", StringComparison.OrdinalIgnoreCase) || (ch & 0x20000020u) != 0) && vAddr > 0 && rSize > 0)
            {
                foundCode = true;
                sectionCaps[i] = 262144;
            }
            if (relocRva > 0 && relocRva >= vAddr && (ulong)relocRva < (ulong)vAddr + spanSize)
                sectionCaps[i] = Math.Max(sectionCaps.GetValueOrDefault(i), 2 * 1024 * 1024);
            if (expRva > 0 && expRva >= vAddr && (ulong)expRva < (ulong)vAddr + spanSize)
                sectionCaps[i] = Math.Max(sectionCaps.GetValueOrDefault(i), 1024 * 1024);
        }

        var slices = new List<(int Index, byte[] Data)>();
        var totalSize = tableEnd;
        foreach (var (secIdx, cap) in sectionCaps)
        {
            if (budgetRemaining < 64) break;
            var off = pe.SectionTableOffset + secIdx * 40;
            var rSize = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(off + 16, 4));
            var rPtr = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(off + 20, 4));
            if (rPtr == 0 || rSize == 0 || (long)rPtr >= fileLength) continue;

            var avail = (long)Math.Min(rSize, (uint)Math.Min(cap, budgetRemaining));
            avail = Math.Min(avail, fileLength - rPtr);
            if (avail <= 0) continue;

            fs.Seek(rPtr, SeekOrigin.Begin);
            var secData = new byte[(int)avail];
            var secRead = ReadExactUpTo(fs, secData, 0, secData.Length);
            budgetRemaining = Math.Max(0, budgetRemaining - secRead);
            if (secRead <= 0) continue;
            if (secRead < secData.Length) secData = secData[..secRead];

            slices.Add((secIdx, secData));
            totalSize += secRead;
        }

        var compact = new byte[totalSize];
        Buffer.BlockCopy(hdr, 0, compact, 0, tableEnd);

        // Zero omitted section file offsets so TryRvaToFileOffset never reads into another section's bytes.
        for (var i = 0; i < pe.SectionCount; i++)
        {
            var off = pe.SectionTableOffset + i * 40;
            BinaryPrimitives.WriteUInt32LittleEndian(compact.AsSpan(off + 16, 4), 0);
            BinaryPrimitives.WriteUInt32LittleEndian(compact.AsSpan(off + 20, 4), 0);
        }

        var cursor = tableEnd;
        foreach (var (secIdx, secData) in slices)
        {
            Buffer.BlockCopy(secData, 0, compact, cursor, secData.Length);
            var off = pe.SectionTableOffset + secIdx * 40;
            BinaryPrimitives.WriteUInt32LittleEndian(compact.AsSpan(off + 16, 4), (uint)secData.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(compact.AsSpan(off + 20, 4), (uint)cursor);
            cursor += secData.Length;
        }

        peBytes = compact;
        return true;
    }

    private static int ReadExactUpTo(FileStream fs, byte[] buffer, int offset, int count)
    {
        var total = 0;
        while (total < count)
        {
            var n = fs.Read(buffer, offset + total, count - total);
            if (n == 0) break;
            total += n;
        }
        return total;
    }

    internal static bool TryGetPrimaryCodeSection(ReadOnlySpan<byte> diskPe, out uint virtualRva, out uint virtualSize)
    {
        virtualRva = 0;
        virtualSize = 0;
        if (!TryParsePeHeaders(diskPe, out var pe)) return false;

        for (var i = 0; i < pe.SectionCount; i++)
        {
            var off = pe.SectionTableOffset + i * 40;
            if (off + 40 > diskPe.Length) break;
            var secName = Encoding.ASCII.GetString(diskPe.Slice(off, 8)).TrimEnd('\0', ' ');
            var vSize = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(off + 8, 4));
            var vAddr = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(off + 12, 4));
            var rSize = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(off + 16, 4));
            var ch = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(off + 36, 4));
            var isExec = (ch & 0x20000020u) != 0;
            if ((secName.Equals(".text", StringComparison.OrdinalIgnoreCase) || isExec) && vAddr > 0 && rSize > 0)
            {
                virtualRva = vAddr;
                virtualSize = vSize > 0 ? Math.Min(vSize, rSize) : rSize;
                return true;
            }
        }
        return false;
    }

    internal static MemoryPatchDiff? DiffMemoryTextAgainstDisk(
        ReadOnlySpan<byte> diskPe,
        ReadOnlySpan<byte> memText,
        uint textVirtualRva = 0,
        ulong imageBaseDelta = 0)
    {
        _ = imageBaseDelta; // Relocations are masked precisely via .reloc table below.
        if (memText.IsEmpty || !TryParsePeHeaders(diskPe, out var pe))
            return null;

        uint rawPtr = 0;
        uint rawSize = 0;
        uint virtualSize = 0;
        for (var i = 0; i < pe.SectionCount; i++)
        {
            var off = pe.SectionTableOffset + i * 40;
            if (off + 40 > diskPe.Length) break;
            var vSize = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(off + 8, 4));
            var vAddr = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(off + 12, 4));
            var rSize = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(off + 16, 4));
            var rPtr = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(off + 20, 4));
            var ch = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(off + 36, 4));
            var match = textVirtualRva != 0 ? vAddr == textVirtualRva : ((ch & 0x20000020u) != 0 && vAddr > 0 && rSize > 0);
            if (match)
            {
                textVirtualRva = vAddr;
                rawPtr = rPtr;
                rawSize = rSize;
                virtualSize = vSize > 0 ? Math.Min(vSize, rSize) : rSize;
                break;
            }
        }

        if (rawPtr == 0 || rawSize == 0 || (ulong)rawPtr >= (ulong)diskPe.Length)
            return null;

        var maxDisk = (int)Math.Min((ulong)virtualSize, (ulong)diskPe.Length - rawPtr);
        var compareLen = Math.Min(maxDisk, memText.Length);
        if (compareLen <= 0) return null;

        var diskCode = diskPe.Slice((int)rawPtr, compareLen);
        var memCode = memText[..compareLen];

        // Quick identical short-circuit before building relocation mask
        if (diskCode.SequenceEqual(memCode))
            return null;

        var skipMask = new bool[compareLen];
        ApplyRelocMask(diskPe, pe, textVirtualRva, skipMask);
        ApplyIatMask(diskPe, pe, textVirtualRva, skipMask);

        var modifiedBytes = 0;
        var regionCount = 0;
        var firstIdx = -1;
        var firstRegionLen = 0;
        var inRegion = false;

        for (var i = 0; i < compareLen; i++)
        {
            if (skipMask[i] || diskCode[i] == memCode[i])
            {
                inRegion = false;
                continue;
            }
            modifiedBytes++;
            if (!inRegion)
            {
                regionCount++;
                if (firstIdx < 0) firstIdx = i;
                inRegion = true;
            }
            if (regionCount == 1)
                firstRegionLen++;
        }

        if (modifiedBytes == 0 || firstIdx < 0)
            return null;

        var firstRva = textVirtualRva + (uint)firstIdx;
        var previewLen = Math.Min(8, Math.Max(1, Math.Min(firstRegionLen, compareLen - firstIdx)));
        var memSlice = memCode.Slice(firstIdx, compareLen - firstIdx);

        var isInlineHook = IsInlineHookPattern(memSlice, firstRegionLen);
        var kind = isInlineHook ? "InlineHook" : modifiedBytes >= 64 ? "ModuleStomp" : "CodePatch";
        var exportSymbol = TryResolveNearestExport(diskPe, pe, firstRva);
        var symSuffix = exportSymbol is not null ? $" @ {exportSymbol}" : "";
        var diskHex = FormatHexPreview(diskCode.Slice(firstIdx, previewLen));
        var memHex = FormatHexPreview(memCode.Slice(firstIdx, previewLen));

        var detail = $"{kind}{symSuffix} (RVA 0x{firstRva:X}, {modifiedBytes}B/{regionCount} bolge): disk=[{diskHex}] -> mem=[{memHex}]";
        return new MemoryPatchDiff(modifiedBytes, regionCount, firstRva, kind, detail);
    }

    private static bool IsInlineHookPattern(ReadOnlySpan<byte> memSlice, int regionLen)
    {
        if (memSlice.IsEmpty) return false;
        if (memSlice[0] is 0xE9 or 0xEB or 0xCC) return true;
        if (memSlice.Length >= 2 && memSlice[0] == 0xFF && memSlice[1] is 0x25 or 0x15) return true;
        if (memSlice.Length >= 6 && memSlice[0] == 0x68 && memSlice[5] == 0xC3) return true;
        if (memSlice.Length >= 12 && memSlice[0] == 0x48 && memSlice[1] == 0xB8 &&
            memSlice[10] == 0xFF && (memSlice[11] == 0xE0 || memSlice[11] == 0xD0)) return true;
        if (memSlice.Length >= 12 && memSlice[0] == 0x49 && memSlice[1] is 0xBA or 0xBB &&
            memSlice.Length >= 13 && memSlice[10] == 0x41 && memSlice[11] == 0xFF && (memSlice[12] is 0xE2 or 0xE3 or 0xD2 or 0xD3)) return true;
        return regionLen is >= 4 and <= 16;
    }

    private static void ApplyRelocMask(ReadOnlySpan<byte> diskPe, PeInfo pe, uint textRva, bool[] skipMask)
    {
        var (relocRva, relocSize) = ReadDataDirectory(diskPe, pe, 5);
        if (relocRva == 0 || relocSize < 8) return;
        if (!TryRvaToFileOffset(diskPe, pe, relocRva, out var fileOff)) return;

        var pos = fileOff;
        var end = Math.Min((long)diskPe.Length, (long)fileOff + relocSize);
        var textEnd = (ulong)textRva + (ulong)skipMask.Length;

        while (pos + 8 <= end)
        {
            var pageRva = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(pos, 4));
            var blockSize = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(pos + 4, 4));
            if (blockSize < 8 || (long)pos + blockSize > end) break;

            var count = (int)((blockSize - 8) / 2);
            for (var i = 0; i < count; i++)
            {
                var entry = BinaryPrimitives.ReadUInt16LittleEndian(diskPe.Slice(pos + 8 + i * 2, 2));
                var type = entry >> 12;
                if (type == 4) { i++; continue; } // IMAGE_REL_BASED_HIGHADJ consumes an extra 16-bit parameter word
                var off = (uint)(entry & 0x0FFF);
                var width = type == 10 ? 8 : type == 3 ? 4 : type is 1 or 2 ? 2 : 0;
                if (width == 0) continue;

                var targetRva = (ulong)pageRva + off;
                if (targetRva + (ulong)width <= textRva || targetRva >= textEnd) continue;
                for (var b = 0; b < width; b++)
                {
                    var rel = (long)(targetRva + (uint)b) - textRva;
                    if (rel >= 0 && rel < skipMask.Length)
                        skipMask[rel] = true;
                }
            }
            pos += (int)blockSize;
        }
    }

    private static void ApplyIatMask(ReadOnlySpan<byte> diskPe, PeInfo pe, uint textRva, bool[] skipMask)
    {
        var (iatRva, iatSize) = ReadDataDirectory(diskPe, pe, 12);
        if (iatRva == 0 || iatSize == 0) return;
        var textEnd = (ulong)textRva + (ulong)skipMask.Length;
        var iatEnd = (ulong)iatRva + iatSize;
        if (iatEnd <= textRva || iatRva >= textEnd) return;

        var start = Math.Max(textRva, iatRva);
        var stop = Math.Min(textEnd, iatEnd);
        for (var rva = start; rva < stop; rva++)
        {
            var idx = (int)(rva - textRva);
            if ((uint)idx < (uint)skipMask.Length)
                skipMask[idx] = true;
        }
    }

    private static string? TryResolveNearestExport(ReadOnlySpan<byte> diskPe, PeInfo pe, uint targetRva)
    {
        var (expRva, expSize) = ReadDataDirectory(diskPe, pe, 0);
        if (expRva == 0 || expSize < 40 || !TryRvaToFileOffset(diskPe, pe, expRva, out var expOff) || expOff + 40 > diskPe.Length)
            return null;

        var expEnd = (ulong)expRva + expSize;
        var numFuncs = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(expOff + 20, 4));
        var numNames = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(expOff + 24, 4));
        var funcsRva = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(expOff + 28, 4));
        var namesRva = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(expOff + 32, 4));
        var ordsRva = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(expOff + 36, 4));

        if (!TryRvaToFileOffset(diskPe, pe, funcsRva, out var funcsOff) ||
            !TryRvaToFileOffset(diskPe, pe, namesRva, out var namesOff) ||
            !TryRvaToFileOffset(diskPe, pe, ordsRva, out var ordsOff))
            return null;

        string? bestName = null;
        uint bestDelta = 4096;
        var count = (int)Math.Min(numNames, 4096);
        for (var i = 0; i < count; i++)
        {
            if (namesOff + (i + 1) * 4 > diskPe.Length || ordsOff + (i + 1) * 2 > diskPe.Length) break;
            var ord = BinaryPrimitives.ReadUInt16LittleEndian(diskPe.Slice(ordsOff + i * 2, 2));
            if (ord >= numFuncs || funcsOff + (ord + 1) * 4 > diskPe.Length) continue;
            var fnRva = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(funcsOff + ord * 4, 4));
            if (fnRva == 0 || fnRva > targetRva || (fnRva >= expRva && fnRva < expEnd)) continue;

            var delta = targetRva - fnRva;
            if (delta < bestDelta)
            {
                var nameRva = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(namesOff + i * 4, 4));
                if (TryRvaToFileOffset(diskPe, pe, nameRva, out var nOff))
                {
                    var fnName = ReadNullTermAscii(diskPe, nOff, 64);
                    if (!string.IsNullOrEmpty(fnName))
                    {
                        bestDelta = delta;
                        bestName = delta == 0 ? fnName : $"{fnName}+0x{delta:X}";
                        if (delta == 0) break;
                    }
                }
            }
        }
        return bestName;
    }

    private static bool TryInspectExportForwarders(
        ReadOnlySpan<byte> diskPe,
        PeInfo pe,
        out int forwardedCount,
        out List<string> sampleTargets,
        out bool suspiciousForwarder)
    {
        forwardedCount = 0;
        sampleTargets = [];
        suspiciousForwarder = false;

        var (expRva, expSize) = ReadDataDirectory(diskPe, pe, 0);
        if (expRva == 0 || expSize < 40 || !TryRvaToFileOffset(diskPe, pe, expRva, out var expOff) || expOff + 40 > diskPe.Length)
            return false;

        var numFuncs = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(expOff + 20, 4));
        var funcsRva = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(expOff + 28, 4));
        if (numFuncs == 0 || !TryRvaToFileOffset(diskPe, pe, funcsRva, out var funcsOff))
            return false;

        var expEnd = (ulong)expRva + expSize;
        var seenModules = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var limit = (int)Math.Min(numFuncs, 2048);
        for (var i = 0; i < limit; i++)
        {
            if (funcsOff + (i + 1) * 4 > diskPe.Length) break;
            var fnRva = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(funcsOff + i * 4, 4));
            if (fnRva >= expRva && fnRva < expEnd && TryRvaToFileOffset(diskPe, pe, fnRva, out var fwdOff))
            {
                var fwdText = ReadNullTermAscii(diskPe, fwdOff, 96);
                if (string.IsNullOrEmpty(fwdText)) continue;

                // Routine signed Windows DLLs forward to API-Sets or stock Windows OS DLLs (System32).
                var isSystemApiSet = fwdText.StartsWith("api-ms-win-", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.StartsWith("ext-ms-win-", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.StartsWith("NTDLL.", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.StartsWith("KERNELBASE.", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.StartsWith("KERNEL32.", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.StartsWith("MSWSOCK.", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.StartsWith("DBGCORE.", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.StartsWith("SHUNIMPL.", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.StartsWith("UCRTBASE.", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.StartsWith("USER32.", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.StartsWith("ADVAPI32.", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.StartsWith("OLE32.", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.StartsWith("COMBASE.", StringComparison.OrdinalIgnoreCase);
                if (isSystemApiSet) continue;

                forwardedCount++;
                if (fwdText.Contains("_orig", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.Contains("_real", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.Contains("_bak", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.Contains(".orig", StringComparison.OrdinalIgnoreCase) ||
                    fwdText.Contains(":\\", StringComparison.Ordinal))
                {
                    suspiciousForwarder = true;
                }

                var targetMod = fwdText.Split('.')[0];
                if (!string.IsNullOrEmpty(targetMod) && seenModules.Add(targetMod) && sampleTargets.Count < 3)
                    sampleTargets.Add(fwdText);
            }
        }
        return forwardedCount > 0;
    }

    private static bool HasWritableExecutableSection(ReadOnlySpan<byte> diskPe, PeInfo pe, out string sectionName)
    {
        sectionName = "";
        const uint writeExec = 0x20000000u | 0x80000000u; // IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE
        for (var i = 0; i < pe.SectionCount; i++)
        {
            var off = pe.SectionTableOffset + i * 40;
            if (off + 40 > diskPe.Length) break;
            var ch = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(off + 36, 4));
            if ((ch & writeExec) == writeExec)
            {
                sectionName = Encoding.ASCII.GetString(diskPe.Slice(off, 8)).TrimEnd('\0', ' ');
                if (string.IsNullOrEmpty(sectionName)) sectionName = $"sec#{i}";
                return true;
            }
        }
        return false;
    }

    private static long ComputePeOverlayBytes(ReadOnlySpan<byte> diskPe, PeInfo pe, long actualFileSize)
    {
        long maxEnd = 0;
        for (var i = 0; i < pe.SectionCount; i++)
        {
            var off = pe.SectionTableOffset + i * 40;
            if (off + 40 > diskPe.Length) break;
            var rSize = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(off + 16, 4));
            var rPtr = BinaryPrimitives.ReadUInt32LittleEndian(diskPe.Slice(off + 20, 4));
            var end = (long)rPtr + rSize;
            if (end > maxEnd) maxEnd = end;
        }
        var (certOff, certSize) = ReadDataDirectory(diskPe, pe, 4); // Security directory is file offset + size
        if (certOff > 0 && certSize > 0)
        {
            var certEnd = (long)certOff + certSize;
            if (certEnd > maxEnd) maxEnd = certEnd;
        }
        return maxEnd > 0 && actualFileSize > maxEnd ? actualFileSize - maxEnd : 0;
    }

    private static bool TryParsePeHeaders(ReadOnlySpan<byte> data, out PeInfo pe)
    {
        pe = default;
        if (data.Length < 0x80 || data[0] != (byte)'M' || data[1] != (byte)'Z')
            return false;
        var eLfaNew = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(0x3C, 4));
        if (eLfaNew < 0x40 || eLfaNew > data.Length - 28)
            return false;
        if (data[eLfaNew] != (byte)'P' || data[eLfaNew + 1] != (byte)'E' ||
            data[eLfaNew + 2] != 0 || data[eLfaNew + 3] != 0)
            return false;

        var coff = eLfaNew + 4;
        var secCount = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(coff + 2, 2));
        var optSize = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(coff + 16, 2));
        if (secCount is 0 or > 64 || optSize < 64) return false;

        var optOffset = coff + 20;
        if (optOffset + 2 > data.Length) return false;
        var magic = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(optOffset, 2));
        var minOptSize = magic == 0x20B ? 112 : magic == 0x10B ? 96 : int.MaxValue;
        if (optSize < minOptSize || optOffset + optSize > data.Length) return false;

        var dirOffset = magic == 0x20B ? optOffset + 112 : optOffset + 96;
        var numDirs = magic == 0x20B
            ? BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(optOffset + 108, 4))
            : BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(optOffset + 92, 4));

        pe = new PeInfo(coff, optOffset, secCount, optSize, coff + 20 + optSize, dirOffset, Math.Min(numDirs, 16u));
        return true;
    }

    private static (uint Rva, uint Size) ReadDataDirectory(ReadOnlySpan<byte> data, PeInfo pe, int index)
    {
        if (index < 0 || index >= pe.DirectoryCount) return (0, 0);
        var off = pe.DataDirectoryOffset + index * 8;
        var optEnd = Math.Min(data.Length, pe.OptionalOffset + pe.OptionalSize);
        if (off + 8 > optEnd) return (0, 0);
        return (
            BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off + 4, 4)));
    }

    private static bool TryRvaToFileOffset(ReadOnlySpan<byte> data, PeInfo pe, uint rva, out int fileOffset)
    {
        for (var i = 0; i < pe.SectionCount; i++)
        {
            var off = pe.SectionTableOffset + i * 40;
            if (off + 40 > data.Length) break;
            var vSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off + 8, 4));
            var vAddr = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off + 12, 4));
            var rSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off + 16, 4));
            var rPtr = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off + 20, 4));
            var spanSize = Math.Max(vSize, rSize);
            if (rva >= vAddr && (ulong)rva < (ulong)vAddr + spanSize)
            {
                var rel = rva - vAddr;
                if (rel < rSize && (ulong)rPtr + rel < (ulong)data.Length)
                {
                    fileOffset = (int)(rPtr + rel);
                    return true;
                }
            }
        }
        fileOffset = 0;
        return false;
    }

    private static string ReadNullTermAscii(ReadOnlySpan<byte> data, int offset, int maxLen)
    {
        if (offset < 0 || offset >= data.Length) return "";
        var end = Math.Min(data.Length, offset + maxLen);
        var len = 0;
        while (offset + len < end)
        {
            var b = data[offset + len];
            if (b == 0 || b < 0x20 || b >= 0x7F) break;
            len++;
        }
        return len > 0 ? Encoding.ASCII.GetString(data.Slice(offset, len)) : "";
    }

    private static string FormatHexPreview(ReadOnlySpan<byte> slice)
    {
        var sb = new StringBuilder(slice.Length * 3);
        for (var i = 0; i < slice.Length; i++)
        {
            if (i > 0) sb.Append(' ');
            sb.Append(slice[i].ToString("X2", CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }

    private static string? CleanMeta(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var clean = new string(raw.Where(c => !char.IsControl(c)).ToArray()).Trim();
        if (clean.Length == 0) return null;
        return clean.Length <= 64 ? clean : clean[..64];
    }

    private readonly record struct PeInfo(
        int CoffOffset,
        int OptionalOffset,
        ushort SectionCount,
        ushort OptionalSize,
        int SectionTableOffset,
        int DataDirectoryOffset,
        uint DirectoryCount);
}
