using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Fosheptic.Scanner.Analysis;

internal sealed record PeSectionProfile(
    string Name,
    uint VirtualSize,
    uint VirtualAddress,
    uint RawSize,
    uint PointerToRawData,
    double ShannonEntropy,
    bool IsExecutable,
    bool IsWritable);

internal sealed record PeRiskyImportFlag(
    string Category,
    string Severity,
    IReadOnlyList<string> MatchedApis,
    string Description);

internal sealed record PeDeepProfile(
    string FilePath,
    bool IsValidPe,
    bool Is64Bit,
    string MachineType,
    DateTimeOffset? CompileTimestampUtc,
    string DetectedCompilerOrPacker,
    double MaxSectionEntropy,
    string Imphash,
    IReadOnlyList<PeSectionProfile> Sections,
    IReadOnlyList<string> ImportedDlls,
    int ImportedFunctionCount,
    IReadOnlyList<PeRiskyImportFlag> RiskyImportFlags,
    string? Error);

internal static class PeDeepProfiler
{
    private const long MaxReadBytes = 48L * 1024 * 1024;
    private const uint MemExecute = 0x20000000;
    private const uint MemWrite = 0x80000000;

    internal static PeDeepProfile AnalyzeFile(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return Invalid(path ?? "", "File path is empty.");

        try
        {
            var fullPath = Path.GetFullPath(path);
            var info = new FileInfo(fullPath);
            if (!info.Exists)
                return Invalid(fullPath, "File does not exist.");
            if (info.Length < 64)
                return Invalid(fullPath, "File is smaller than minimum PE size.");

            var toRead = (int)Math.Min(info.Length, MaxReadBytes);
            var buffer = new byte[toRead];
            using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536);
            var totalRead = 0;
            while (totalRead < toRead)
            {
                var read = fs.Read(buffer, totalRead, toRead - totalRead);
                if (read == 0) break;
                totalRead += read;
            }
            return AnalyzeBytes(buffer.AsSpan(0, totalRead), fullPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            return Invalid(path, ex.Message);
        }
        catch (Exception ex)
        {
            return Invalid(path, ex.Message);
        }
    }

    internal static PeDeepProfile AnalyzeBytes(ReadOnlySpan<byte> data, string displayPath = "")
    {
        try
        {
            if (data.Length < 0x40 || data[0] != 0x4D || data[1] != 0x5A)
                return Invalid(displayPath, "Missing MZ DOS header.");

            var eLfanew = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(0x3C, 4));
            if (eLfanew < 0x40 || eLfanew > data.Length - 24)
                return Invalid(displayPath, "Invalid PE e_lfanew offset.");

            if (data[eLfanew] != 0x50 || data[eLfanew + 1] != 0x45 || data[eLfanew + 2] != 0x00 || data[eLfanew + 3] != 0x00)
                return Invalid(displayPath, "Missing PE\\0\\0 signature.");

            var coffOffset = eLfanew + 4;
            var machine = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(coffOffset, 2));
            var numSections = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(coffOffset + 2, 2));
            var timestampRaw = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(coffOffset + 4, 4));
            var optHeaderSize = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(coffOffset + 16, 2));

            if (numSections > 96)
                return Invalid(displayPath, "Unreasonable section count.");

            var optOffset = coffOffset + 20;
            if (optHeaderSize < 24 || optOffset + optHeaderSize > data.Length)
                return Invalid(displayPath, "Truncated optional header.");

            var magic = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(optOffset, 2));
            bool is64Bit;
            int dataDirBase;
            uint numDataDirs;

            if (magic == 0x10B && optHeaderSize >= 96)
            {
                is64Bit = false;
                numDataDirs = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(optOffset + 92, 4));
                dataDirBase = optOffset + 96;
            }
            else if (magic == 0x20B && optHeaderSize >= 112)
            {
                is64Bit = true;
                numDataDirs = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(optOffset + 108, 4));
                dataDirBase = optOffset + 112;
            }
            else
            {
                return Invalid(displayPath, $"Unsupported optional header magic 0x{magic:X4}.");
            }

            var sectionsStart = optOffset + optHeaderSize;
            var sections = new List<PeSectionProfile>(numSections);
            double maxEntropy = 0;

            for (var i = 0; i < numSections; i++)
            {
                var sh = sectionsStart + i * 40;
                if (sh + 40 > data.Length) break;

                var rawName = data.Slice(sh, 8);
                var nameLen = rawName.IndexOf((byte)0);
                if (nameLen < 0) nameLen = 8;
                var secName = Encoding.ASCII.GetString(rawName[..nameLen]).Trim();

                var vSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(sh + 8, 4));
                var vAddr = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(sh + 12, 4));
                var rawSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(sh + 16, 4));
                var ptrRaw = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(sh + 20, 4));
                var chars = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(sh + 36, 4));

                var entropy = 0.0;
                if (rawSize > 0 && ptrRaw < (uint)data.Length)
                {
                    var avail = (int)Math.Min(rawSize, (uint)(data.Length - (int)ptrRaw));
                    if (avail > 0)
                    {
                        entropy = ComputeShannonEntropy(data.Slice((int)ptrRaw, avail));
                        if (entropy > maxEntropy) maxEntropy = entropy;
                    }
                }

                sections.Add(new PeSectionProfile(
                    secName,
                    vSize,
                    vAddr,
                    rawSize,
                    ptrRaw,
                    Math.Round(entropy, 2),
                    (chars & MemExecute) != 0,
                    (chars & MemWrite) != 0));
            }

            var hasClrHeader = false;
            if (numDataDirs > 14 && dataDirBase + 15 * 8 <= optOffset + optHeaderSize && dataDirBase + 15 * 8 <= data.Length)
            {
                var clrRva = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(dataDirBase + 14 * 8, 4));
                var clrSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(dataDirBase + 14 * 8 + 4, 4));
                hasClrHeader = clrRva != 0 && clrSize >= 0x48;
            }

            var importedDlls = new List<string>();
            var importedFunctions = new List<string>();
            var imphashPairs = new List<string>();

            if (numDataDirs > 1 && dataDirBase + 16 <= optOffset + optHeaderSize && dataDirBase + 16 <= data.Length)
            {
                var importRva = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(dataDirBase + 8, 4));
                var importSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(dataDirBase + 12, 4));
                if (importRva != 0 && importSize >= 20)
                {
                    ParseImports(data, sections, importRva, is64Bit, importedDlls, importedFunctions, imphashPairs);
                }
            }

            var imphash = ComputeImphash(imphashPairs);
            var compilerOrPacker = DetectPackerOrCompiler(data, sections, hasClrHeader, maxEntropy);
            var riskyFlags = EvaluateRiskyImports(importedFunctions);

            DateTimeOffset? compileTime = timestampRaw is > 0 and < 0xF0000000
                ? DateTimeOffset.FromUnixTimeSeconds(timestampRaw)
                : null;

            return new PeDeepProfile(
                displayPath,
                true,
                is64Bit,
                FormatMachine(machine),
                compileTime,
                compilerOrPacker,
                Math.Round(maxEntropy, 2),
                imphash,
                sections,
                importedDlls,
                importedFunctions.Count,
                riskyFlags,
                null);
        }
        catch (Exception ex)
        {
            return Invalid(displayPath, ex.Message);
        }
    }

    internal static double ComputeShannonEntropy(ReadOnlySpan<byte> span)
    {
        if (span.IsEmpty) return 0.0;
        Span<int> counts = stackalloc int[256];
        foreach (var b in span)
            counts[b]++;

        double len = span.Length;
        double entropy = 0.0;
        for (var i = 0; i < 256; i++)
        {
            var c = counts[i];
            if (c == 0) continue;
            var p = c / len;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    internal static string ComputeImphash(IEnumerable<string> rawPairs)
    {
        var list = rawPairs.Where(p => !string.IsNullOrWhiteSpace(p)).ToList();
        if (list.Count == 0) return string.Empty;
        var joined = string.Join(',', list);
        var hash = MD5.HashData(Encoding.ASCII.GetBytes(joined));
        return Convert.ToHexStringLower(hash);
    }

    private static void ParseImports(
        ReadOnlySpan<byte> data,
        List<PeSectionProfile> sections,
        uint importRva,
        bool is64Bit,
        List<string> importedDlls,
        List<string> importedFunctions,
        List<string> imphashPairs)
    {
        var descOffset = RvaToFileOffset(importRva, sections, data.Length);
        if (descOffset < 0) return;

        var seenDlls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var idx = 0; idx < 512; idx++)
        {
            var off = descOffset + idx * 20;
            if (off < 0 || off + 20 > data.Length) break;

            var origFirstThunk = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off, 4));
            var nameRva = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off + 12, 4));
            var firstThunk = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off + 16, 4));

            if (origFirstThunk == 0 && nameRva == 0 && firstThunk == 0) break;
            if (nameRva == 0) continue;

            var nameOff = RvaToFileOffset(nameRva, sections, data.Length);
            var dllName = ReadAsciiZ(data, nameOff, 256);
            if (string.IsNullOrWhiteSpace(dllName)) continue;

            if (seenDlls.Add(dllName))
                importedDlls.Add(dllName);

            var imphashDll = NormalizeImphashDllName(dllName);
            var thunkRva = origFirstThunk != 0 ? origFirstThunk : firstThunk;
            var thunkOff = RvaToFileOffset(thunkRva, sections, data.Length);
            if (thunkOff < 0) continue;

            var step = is64Bit ? 8 : 4;
            for (var t = 0; t < 4096 && importedFunctions.Count < 16384; t++)
            {
                var cur = thunkOff + t * step;
                if (cur < 0 || cur + step > data.Length) break;

                ulong thunkVal = is64Bit
                    ? BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(cur, 8))
                    : BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(cur, 4));
                if (thunkVal == 0) break;

                var isOrdinal = is64Bit ? (thunkVal & 0x8000000000000000UL) != 0 : (thunkVal & 0x80000000UL) != 0;
                if (isOrdinal)
                {
                    var ord = (ushort)(thunkVal & 0xFFFF);
                    var ordName = $"ord{ord}";
                    importedFunctions.Add(ordName);
                    imphashPairs.Add($"{imphashDll}.{ordName}");
                    continue;
                }

                var hintNameRva = (uint)(thunkVal & 0x7FFFFFFFUL);
                var hintNameOff = RvaToFileOffset(hintNameRva, sections, data.Length);
                if (hintNameOff < 0 || hintNameOff + 2 >= data.Length) continue;

                var funcName = ReadAsciiZ(data, hintNameOff + 2, 256);
                if (string.IsNullOrWhiteSpace(funcName)) continue;

                importedFunctions.Add(funcName);
                imphashPairs.Add($"{imphashDll}.{funcName.ToLowerInvariant()}");
            }
        }
    }

    private static string NormalizeImphashDllName(string dllName)
    {
        var lower = dllName.Trim().ToLowerInvariant();
        if (lower.EndsWith(".dll", StringComparison.Ordinal) ||
            lower.EndsWith(".ocx", StringComparison.Ordinal) ||
            lower.EndsWith(".sys", StringComparison.Ordinal))
        {
            return lower[..^4];
        }
        return lower;
    }

    private static int RvaToFileOffset(uint rva, List<PeSectionProfile> sections, int dataLength)
    {
        foreach (var s in sections)
        {
            var span = Math.Max(s.VirtualSize, s.RawSize);
            if (span == 0) continue;
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + span)
            {
                var delta = rva - s.VirtualAddress;
                if (delta >= s.RawSize) return -1;
                var fileOff = (long)s.PointerToRawData + delta;
                return fileOff >= 0 && fileOff < dataLength ? (int)fileOff : -1;
            }
        }
        return rva < (uint)dataLength ? (int)rva : -1;
    }

    private static string ReadAsciiZ(ReadOnlySpan<byte> data, int offset, int maxLen)
    {
        if (offset < 0 || offset >= data.Length) return string.Empty;
        var limit = Math.Min(maxLen, data.Length - offset);
        var slice = data.Slice(offset, limit);
        var zero = slice.IndexOf((byte)0);
        if (zero >= 0) slice = slice[..zero];
        return Encoding.ASCII.GetString(slice);
    }

    private static string DetectPackerOrCompiler(
        ReadOnlySpan<byte> data,
        List<PeSectionProfile> sections,
        bool hasClrHeader,
        double maxEntropy)
    {
        foreach (var sec in sections)
        {
            var n = sec.Name.ToLowerInvariant();
            if (n.StartsWith("upx", StringComparison.Ordinal)) return "UPX";
            if (n.StartsWith(".vmp", StringComparison.Ordinal)) return "VMProtect";
            if (n.Contains("themida", StringComparison.Ordinal) || n.Contains("winlice", StringComparison.Ordinal)) return "Themida";
            if (n.Contains("mpress", StringComparison.Ordinal)) return "MPRESS";
            if (n.Contains("aspack", StringComparison.Ordinal)) return "ASPack";
            if (n.Contains("petite", StringComparison.Ordinal)) return "Petite";
            if (n.Contains("enigma", StringComparison.Ordinal)) return "Enigma Protector";
        }

        if (ContainsAscii(data, "MEI\x0C\x0B\x0A\x0B\x0E"u8) || ContainsAscii(data, "_MEIPASS"u8))
            return "PyInstaller";

        if (sections.Any(s => s.Name.Equals(".gopclntab", StringComparison.OrdinalIgnoreCase)) ||
            ContainsAscii(data, "Go build ID:"u8))
            return "Go";

        if (ContainsAscii(data, "rustc/"u8) || ContainsAscii(data, "rust_begin_unwind"u8))
            return "Rust";

        if (hasClrHeader)
            return ".NET (CLR)";

        if (maxEntropy >= 7.25)
            return "Packed / High-Entropy Native PE";

        return "MSVC / Native PE";
    }

    private static bool ContainsAscii(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle)
    {
        var scanLen = Math.Min(haystack.Length, 4 * 1024 * 1024);
        if (haystack[..scanLen].IndexOf(needle) >= 0) return true;
        if (haystack.Length > scanLen)
        {
            var tailStart = Math.Max(0, haystack.Length - 2 * 1024 * 1024);
            return haystack[tailStart..].IndexOf(needle) >= 0;
        }
        return false;
    }

    private static IReadOnlyList<PeRiskyImportFlag> EvaluateRiskyImports(List<string> importedFunctions)
    {
        if (importedFunctions.Count == 0) return [];
        var set = new HashSet<string>(importedFunctions, StringComparer.OrdinalIgnoreCase);
        var flags = new List<PeRiskyImportFlag>();

        if (set.Contains("VirtualAllocEx") && set.Contains("WriteProcessMemory") &&
            (set.Contains("CreateRemoteThread") || set.Contains("CreateRemoteThreadEx") || set.Contains("NtCreateThreadEx") || set.Contains("QueueUserAPC")))
        {
            var matched = new[] { "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "QueueUserAPC" }
                .Where(set.Contains).ToArray();
            flags.Add(new PeRiskyImportFlag(
                "Process Injection",
                "high",
                matched,
                "Imports classic cross-process memory allocation, write, and remote execution APIs."));
        }

        if (set.Contains("NtUnmapViewOfSection") || set.Contains("ZwUnmapViewOfSection"))
        {
            var matched = new[] { "NtUnmapViewOfSection", "ZwUnmapViewOfSection" }.Where(set.Contains).ToArray();
            flags.Add(new PeRiskyImportFlag(
                "Process Hollowing",
                "high",
                matched,
                "Imports section unmapping API frequently used in process hollowing loaders."));
        }

        if (set.Contains("SetWindowsHookExA") || set.Contains("SetWindowsHookExW"))
        {
            var matched = new[] { "SetWindowsHookExA", "SetWindowsHookExW" }.Where(set.Contains).ToArray();
            flags.Add(new PeRiskyImportFlag(
                "Global Input / Message Hook",
                "medium",
                matched,
                "Imports SetWindowsHookEx used for global keyboard/mouse/window event hooks."));
        }

        if (set.Contains("MiniDumpWriteDump"))
        {
            flags.Add(new PeRiskyImportFlag(
                "Process Memory Dumping",
                "high",
                ["MiniDumpWriteDump"],
                "Imports dbghelp MiniDumpWriteDump API capable of dumping target process memory."));
        }

        if (set.Contains("AdjustTokenPrivileges") && (set.Contains("OpenProcessToken") || set.Contains("DuplicateTokenEx")))
        {
            var matched = new[] { "AdjustTokenPrivileges", "OpenProcessToken", "DuplicateTokenEx" }.Where(set.Contains).ToArray();
            flags.Add(new PeRiskyImportFlag(
                "Privilege / Token Manipulation",
                "medium",
                matched,
                "Imports Windows access-token privilege escalation APIs."));
        }

        return flags;
    }

    private static string FormatMachine(ushort machine) => machine switch
    {
        0x8664 => "x64 (AMD64)",
        0x014C => "x86 (I386)",
        0xAA64 => "ARM64",
        0x01C4 => "ARM Thumb-2",
        _ => $"0x{machine:X4}"
    };

    private static PeDeepProfile Invalid(string path, string error) =>
        new(path, false, false, "Unknown", null, "Non-PE / Invalid", 0.0, string.Empty, [], [], 0, [], error);
}
