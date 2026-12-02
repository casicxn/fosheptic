using System.Buffers.Binary;
using System.Globalization;
using System.IO;
using System.Text;

namespace Fosheptic.Scanner;

// Pure parsers used on bounded inputs; no registry values or paths are returned.
internal static class ArtifactParsing
{
    internal static DateTimeOffset? FileTime(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 8) return null;
        try
        {
            var value = BinaryPrimitives.ReadInt64LittleEndian(bytes);
            if (value <= 0) return null;
            var time = new DateTimeOffset(DateTime.FromFileTimeUtc(value));
            return time <= DateTimeOffset.UtcNow ? time : null;
        }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    internal static string? UsbId(string value)
    {
        // Microsoft USB identifiers begin VID_xxxx&PID_yyyy; instance keys are never used.
        if (value.Length < 17 || !value.StartsWith("VID_", StringComparison.OrdinalIgnoreCase) ||
            !value.AsSpan(8, 5).Equals("&PID_", StringComparison.OrdinalIgnoreCase)) return null;
        var vendor = value.AsSpan(4, 4);
        var product = value.AsSpan(13, 4);
        foreach (var c in vendor) if (!Uri.IsHexDigit(c)) return null;
        foreach (var c in product) if (!Uri.IsHexDigit(c)) return null;
        if (value.Length > 17 && value[17] != '&') return null;
        return $"VID_{vendor.ToString().ToUpperInvariant()} PID_{product.ToString().ToUpperInvariant()}";
    }

    internal static string? ExecutableName(string command)
    {
        if (command.Length is 0 or > 2048) return null;
        command = command.TrimStart();
        string path;
        if (command.StartsWith('"'))
        {
            var end = command.IndexOf('"', 1);
            if (end <= 1 || (end + 1 < command.Length && !char.IsWhiteSpace(command[end + 1]))) return null;
            path = command[1..end];
        }
        else
        {
            var end = command.IndexOfAny([' ', '\t']);
            path = end < 0 ? command : command[..end];
        }
        if (path.Contains('%') || path.Contains('"') || path.Contains('/') || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return null;
        var slash = path.LastIndexOf('\\');
        var name = path[(slash + 1)..];
        return name.Length is >= 1 and <= 100 && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or ' ') ? name : null;
    }

    // Parses only documented USN_RECORD_V2, using the record's length and filename offset.
    internal static (string Name, DateTimeOffset Time, string Change)? UsnRecord(ReadOnlySpan<byte> record) =>
        UsnRecordDetailed(record) is { } d ? (d.Name, d.Time, d.Change) : null;

    internal static (string Name, DateTimeOffset Time, string Change, string ReasonHex, string DetailTokens)? UsnRecordDetailed(ReadOnlySpan<byte> record)
    {
        if (record.Length < 60 || BinaryPrimitives.ReadUInt32LittleEndian(record) != record.Length ||
            BinaryPrimitives.ReadUInt16LittleEndian(record[4..]) != 2) return null;
        var length = BinaryPrimitives.ReadUInt16LittleEndian(record[56..]);
        var offset = BinaryPrimitives.ReadUInt16LittleEndian(record[58..]);
        if (length == 0 || length % 2 != 0 || offset < 60 || offset + length > record.Length) return null;
        var name = Encoding.Unicode.GetString(record.Slice(offset, length));
        if (name.Length is < 1 or > 100 || !name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or ' ')) return null;
        var time = FileTime(record.Slice(32, 8));
        if (time is null) return null;
        var reason = BinaryPrimitives.ReadUInt32LittleEndian(record.Slice(40, 4));
        var attrs = BinaryPrimitives.ReadUInt32LittleEndian(record.Slice(52, 4));
        var change = (reason & 0x200) != 0 ? "file-deleted" : (reason & 0x100) != 0 ? "file-created" :
            (reason & 0x3000) != 0 ? "file-renamed" : (reason & 0x7) != 0 ? "file-modified" : "file-change";
        var reasonHex = reason.ToString("X8", CultureInfo.InvariantCulture);
        var tokens = new List<string>(4);
        void AddToken(string token) { if (tokens.Count < 4) tokens.Add(token); }
        if ((reason & 0x100) != 0) AddToken("created");
        if ((reason & 0x200) != 0) AddToken("deleted");
        if ((reason & 0x1) != 0) AddToken("overwritten");
        if ((reason & 0x2) != 0) AddToken("extended");
        if ((reason & 0x4) != 0) AddToken("truncated");
        if ((reason & 0x1000) != 0) AddToken("renamed-old");
        if ((reason & 0x2000) != 0) AddToken("renamed-new");
        if ((reason & 0x8000) != 0) AddToken("timestomp-info");
        if ((reason & 0x800) != 0) AddToken("acl-changed");
        if ((reason & 0x30) != 0) AddToken("ads-stream");
        if ((attrs & 0x2) != 0) AddToken("hidden");
        if ((attrs & 0x4) != 0) AddToken("system");
        if (tokens.Count == 0 && (reason & 0x80000000) != 0) AddToken("closed");
        if (tokens.Count == 0) AddToken("journal-update");
        var detailTokens = string.Join('-', tokens);
        if (detailTokens.Length > 100) detailTokens = detailTokens[..100];
        return (name, time.Value, change, reasonHex, detailTokens);
    }

    internal sealed record ShimCacheEntry(string Path, DateTimeOffset? ModifiedAt);
    internal sealed record AmcacheEntry(string Name, string? FullPath, string? Sha1Hex, DateTimeOffset? LinkDate);

    // Parses Windows AppCompatCache (ShimCache) across Win10/11 (10ts), Win8/8.1 (00ts/0x80/0x80000000) safely.
    internal static IReadOnlyList<ShimCacheEntry> ShimCacheEntries(
        ReadOnlySpan<byte> data, int maxRecords, out bool limited, out bool unsupported, CancellationToken token = default)
    {
        limited = false;
        unsupported = false;
        var results = new List<ShimCacheEntry>();
        if (data.Length < 52 || maxRecords <= 0)
        {
            unsupported = data.Length < 52;
            return results;
        }

        var headerSize = BinaryPrimitives.ReadUInt32LittleEndian(data);
        if (headerSize is >= 48 and <= 256 && (ulong)headerSize + 4 <= (ulong)data.Length &&
            data.Slice((int)headerSize, 4).SequenceEqual("10ts"u8))
        {
            ParseTaggedShimEntries(data, (int)headerSize, maxRecords, results, ref limited, token);
            return results;
        }

        if (headerSize == 0x00000080)
        {
            if (data.Length < 128) { unsupported = true; return results; }
            if (data.Length >= 132 &&
                (data.Slice(128, 4).SequenceEqual("10ts"u8) || data.Slice(128, 4).SequenceEqual("00ts"u8)))
            {
                ParseTaggedShimEntries(data, 128, maxRecords, results, ref limited, token);
                return results;
            }

            var rawCount = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(4, 4));
            var entryLimit = rawCount is > 0 and <= 512 ? rawCount : 512;
            var pos = 128;
            var parsed = 0;
            while (pos <= data.Length - 12 && parsed < entryLimit)
            {
                token.ThrowIfCancellationRequested();
                if (results.Count >= maxRecords) { limited = true; break; }
                var entryLen = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos, 4));
                if (entryLen < 12 || entryLen > (uint)(data.Length - pos)) { limited = true; break; }
                var pathLen = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pos + 8, 2));
                parsed++;
                if (pathLen >= 2 && pathLen <= 2048 && pathLen % 2 == 0 && (uint)pathLen <= entryLen - 12)
                {
                    var path = Encoding.Unicode.GetString(data.Slice(pos + 12, pathLen)).TrimEnd('\0');
                    DateTimeOffset? modTime = entryLen - 12 - pathLen >= 8
                        ? FileTime(data.Slice(pos + 12 + pathLen, 8))
                        : null;
                    if (path.Length > 0 && !path.Any(char.IsControl)) results.Add(new(path, modTime));
                    else limited = true;
                }
                else limited = true;
                pos += (int)entryLen;
            }
            return results;
        }

        if (headerSize == 0x80000000)
        {
            if (data.Length < 128) { unsupported = true; return results; }
            var pos = 128;
            var scanned = 0;
            while (pos <= data.Length - 48 && scanned < 512)
            {
                token.ThrowIfCancellationRequested();
                if (results.Count >= maxRecords) { limited = true; break; }
                var pathLen = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pos, 2));
                scanned++;
                if (pathLen < 2 || pathLen > 2048 || pathLen % 2 != 0 || (uint)pathLen > (uint)(data.Length - pos - 48))
                {
                    limited = true;
                    break;
                }
                var path = Encoding.Unicode.GetString(data.Slice(pos + 16, pathLen)).TrimEnd('\0');
                var modTime = FileTime(data.Slice(pos + 24, 8));
                if (path.Length > 0 && !path.Any(char.IsControl)) results.Add(new(path, modTime));
                else limited = true;
                pos += 48 + pathLen;
            }
            return results;
        }

        unsupported = true;
        return results;
    }

    private static void ParseTaggedShimEntries(
        ReadOnlySpan<byte> data, int startOffset, int maxRecords,
        List<ShimCacheEntry> results, ref bool limited, CancellationToken token)
    {
        var pos = startOffset;
        var scanned = 0;
        const int maxScanned = 512;
        while (pos <= data.Length - 14 && scanned < maxScanned)
        {
            token.ThrowIfCancellationRequested();
            if (results.Count >= maxRecords) { limited = true; break; }
            var tag = data.Slice(pos, 4);
            if (!tag.SequenceEqual("10ts"u8) && !tag.SequenceEqual("00ts"u8))
            {
                limited = true;
                break;
            }
            var entryDataSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos + 8, 4));
            if (entryDataSize < 2 || entryDataSize > (uint)(data.Length - pos - 12))
            {
                limited = true;
                break;
            }
            var pathLen = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pos + 12, 2));
            scanned++;
            if (pathLen >= 2 && pathLen <= 2048 && pathLen % 2 == 0 && (uint)pathLen <= entryDataSize - 2)
            {
                var path = Encoding.Unicode.GetString(data.Slice(pos + 14, pathLen)).TrimEnd('\0');
                DateTimeOffset? modTime = entryDataSize - 2 - pathLen >= 8
                    ? FileTime(data.Slice(pos + 14 + pathLen, 8))
                    : null;
                if (path.Length > 0 && !path.Any(char.IsControl)) results.Add(new(path, modTime));
                else limited = true;
            }
            else limited = true;

            pos += 12 + (int)entryDataSize;
        }
        if (scanned >= maxScanned && pos < data.Length) limited = true;
    }

    // Reads Amcache.hve (regf binary hive) directly from a read-only stream without RegLoadKey or temp files.
    internal static IReadOnlyList<AmcacheEntry> ReadAmcacheHive(
        Stream stream, int maxRecords, out bool limited, out bool missingRoot, CancellationToken token = default)
    {
        limited = false;
        missingRoot = false;
        var results = new List<AmcacheEntry>();
        if (!stream.CanSeek || !stream.CanRead || stream.Length < 4096 || maxRecords <= 0)
        {
            missingRoot = true;
            return results;
        }

        var header = new byte[4096];
        stream.Position = 0;
        if (!ReadExactOrFail(stream, header)) { missingRoot = true; return results; }
        if (!header.AsSpan(0, 4).SequenceEqual("regf"u8)) { missingRoot = true; return results; }

        var rootCell = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0x24, 4));
        var rootFolder = FindSubkey(stream, rootCell, "Root", ref limited, token);
        if (rootFolder is null) { missingRoot = true; return results; }

        var appFiles = FindSubkey(stream, rootFolder.Value, "InventoryApplicationFile", ref limited, token);
        if (appFiles is not null)
        {
            foreach (var entryOffset in EnumerateSubkeys(stream, appFiles.Value, 1024, ref limited, token))
            {
                token.ThrowIfCancellationRequested();
                if (results.Count >= maxRecords) { limited = true; break; }
                var entry = ReadAmcacheFileNode(stream, entryOffset, ref limited);
                if (entry is not null) results.Add(entry);
            }
            return results;
        }

        var legacyFiles = FindSubkey(stream, rootFolder.Value, "File", ref limited, token);
        if (legacyFiles is null) { missingRoot = true; return results; }
        var scanned = 0;
        foreach (var volOffset in EnumerateSubkeys(stream, legacyFiles.Value, 64, ref limited, token))
        {
            foreach (var entryOffset in EnumerateSubkeys(stream, volOffset, 1024 - scanned, ref limited, token))
            {
                token.ThrowIfCancellationRequested();
                scanned++;
                if (results.Count >= maxRecords) { limited = true; return results; }
                var entry = ReadAmcacheFileNode(stream, entryOffset, ref limited);
                if (entry is not null) results.Add(entry);
            }
        }
        return results;
    }

    private static AmcacheEntry? ReadAmcacheFileNode(Stream stream, uint nkOffset, ref bool limited)
    {
        var nk = ReadHiveCell(stream, nkOffset, ref limited);
        if (nk is null || nk.Length < 0x4C || nk[0] != (byte)'n' || nk[1] != (byte)'k') return null;
        var keyName = ReadNkName(nk);
        var valCount = BinaryPrimitives.ReadUInt32LittleEndian(nk.AsSpan(0x24, 4));
        var valListOffset = BinaryPrimitives.ReadUInt32LittleEndian(nk.AsSpan(0x28, 4));
        if (valCount == 0 || valListOffset == 0xFFFFFFFF) return null;
        var valList = ReadHiveCell(stream, valListOffset, ref limited);
        if (valList is null) return null;

        string? longPath = null, name = null, fileId = null, linkDateStr = null;
        DateTimeOffset? linkDateVal = null;
        var count = (int)Math.Min(Math.Min(valCount, 128u), (uint)(valList.Length / 4));
        for (var i = 0; i < count; i++)
        {
            var vkOffset = BinaryPrimitives.ReadUInt32LittleEndian(valList.AsSpan(i * 4, 4));
            var vk = ReadHiveCell(stream, vkOffset, ref limited);
            if (vk is null || vk.Length < 0x14 || vk[0] != (byte)'v' || vk[1] != (byte)'k') continue;
            var vNameLen = BinaryPrimitives.ReadUInt16LittleEndian(vk.AsSpan(0x02, 2));
            if (0x14 + vNameLen > vk.Length) continue;
            var vFlags = BinaryPrimitives.ReadUInt16LittleEndian(vk.AsSpan(0x10, 2));
            var vName = vNameLen == 0 ? "" : ((vFlags & 0x0001) != 0
                ? Encoding.Latin1.GetString(vk, 0x14, vNameLen)
                : Encoding.Unicode.GetString(vk, 0x14, vNameLen));
            var dataType = BinaryPrimitives.ReadUInt32LittleEndian(vk.AsSpan(0x0C, 4));
            if (dataType is 1 or 2)
            {
                var str = ReadVkString(stream, vk, ref limited);
                if (str is null) continue;
                if (vName.Equals("LowerCaseLongPath", StringComparison.OrdinalIgnoreCase) ||
                    vName.Equals("FullPath", StringComparison.OrdinalIgnoreCase) || vName == "15")
                    longPath ??= str;
                else if (vName.Equals("Name", StringComparison.OrdinalIgnoreCase))
                    name ??= str;
                else if (vName.Equals("FileId", StringComparison.OrdinalIgnoreCase) || vName == "101")
                    fileId ??= str;
                else if (vName.Equals("LinkDate", StringComparison.OrdinalIgnoreCase))
                    linkDateStr ??= str;
            }
            else if (dataType == 11 && vName == "11")
            {
                var bytes = ReadVkBytes(stream, vk, ref limited);
                if (bytes is { Length: >= 8 }) linkDateVal ??= FileTime(bytes);
            }
        }

        if (fileId is { Length: > 4 } && fileId.StartsWith("0000", StringComparison.Ordinal))
            fileId = fileId[4..];
        var sha = fileId is { Length: >= 8 and <= 64 } && fileId.All(char.IsAsciiHexDigit) ? fileId : null;
        var cleanPath = longPath is { Length: >= 3 and <= 512 } && !longPath.Any(char.IsControl) &&
            (Path.IsPathFullyQualified(longPath) || longPath.Contains('\\')) ? longPath : null;
        if (linkDateVal is null && linkDateStr is not null &&
            DateTime.TryParse(linkDateStr, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsedDate))
        {
            var dto = new DateTimeOffset(parsedDate, TimeSpan.Zero);
            if (dto >= new DateTimeOffset(1980, 1, 1, 0, 0, 0, TimeSpan.Zero) && dto <= DateTimeOffset.UtcNow)
                linkDateVal = dto;
        }

        var candidateName = name ?? (!string.IsNullOrEmpty(cleanPath) ? Path.GetFileName(cleanPath) : null) ?? keyName;
        if (string.IsNullOrWhiteSpace(candidateName)) return null;
        return new(candidateName, cleanPath, sha, linkDateVal);
    }

    private static uint? FindSubkey(Stream stream, uint parentNkOffset, string targetName, ref bool limited, CancellationToken token)
    {
        foreach (var subOffset in EnumerateSubkeys(stream, parentNkOffset, 2048, ref limited, token))
        {
            token.ThrowIfCancellationRequested();
            var nk = ReadHiveCell(stream, subOffset, ref limited);
            if (nk is null || nk.Length < 0x4C || nk[0] != (byte)'n' || nk[1] != (byte)'k') continue;
            if (string.Equals(ReadNkName(nk), targetName, StringComparison.OrdinalIgnoreCase))
                return subOffset;
        }
        return null;
    }

    private static List<uint> EnumerateSubkeys(Stream stream, uint nkOffset, int maxOut, ref bool limited, CancellationToken token)
    {
        var list = new List<uint>();
        if (maxOut <= 0) return list;
        var nk = ReadHiveCell(stream, nkOffset, ref limited);
        if (nk is null || nk.Length < 0x4C || nk[0] != (byte)'n' || nk[1] != (byte)'k') return list;
        var subCount = BinaryPrimitives.ReadUInt32LittleEndian(nk.AsSpan(0x14, 4));
        var listOffset = BinaryPrimitives.ReadUInt32LittleEndian(nk.AsSpan(0x1C, 4));
        if (subCount == 0 || listOffset == 0xFFFFFFFF) return list;
        var visited = new HashSet<uint>();
        CollectSubkeyList(stream, listOffset, maxOut, list, visited, 0, ref limited, token);
        return list;
    }

    private static void CollectSubkeyList(
        Stream stream, uint listOffset, int maxOut, List<uint> output,
        HashSet<uint> visited, int depth, ref bool limited, CancellationToken token)
    {
        if (depth > 4 || output.Count >= maxOut || !visited.Add(listOffset)) { limited = true; return; }
        token.ThrowIfCancellationRequested();
        var cell = ReadHiveCell(stream, listOffset, ref limited);
        if (cell is null || cell.Length < 4) return;
        var sig0 = cell[0];
        var sig1 = cell[1];
        var count = BinaryPrimitives.ReadUInt16LittleEndian(cell.AsSpan(2, 2));
        if (sig0 == (byte)'l' && (sig1 == (byte)'f' || sig1 == (byte)'h'))
        {
            for (var i = 0; i < count && 4 + i * 8 + 8 <= cell.Length; i++)
            {
                if (output.Count >= maxOut) { limited = true; return; }
                output.Add(BinaryPrimitives.ReadUInt32LittleEndian(cell.AsSpan(4 + i * 8, 4)));
            }
        }
        else if (sig0 == (byte)'l' && sig1 == (byte)'i')
        {
            for (var i = 0; i < count && 4 + i * 4 + 4 <= cell.Length; i++)
            {
                if (output.Count >= maxOut) { limited = true; return; }
                output.Add(BinaryPrimitives.ReadUInt32LittleEndian(cell.AsSpan(4 + i * 4, 4)));
            }
        }
        else if (sig0 == (byte)'r' && sig1 == (byte)'i')
        {
            for (var i = 0; i < count && 4 + i * 4 + 4 <= cell.Length; i++)
            {
                if (output.Count >= maxOut) { limited = true; return; }
                var sub = BinaryPrimitives.ReadUInt32LittleEndian(cell.AsSpan(4 + i * 4, 4));
                CollectSubkeyList(stream, sub, maxOut, output, visited, depth + 1, ref limited, token);
            }
        }
    }

    private static string? ReadNkName(byte[] nk)
    {
        var flags = BinaryPrimitives.ReadUInt16LittleEndian(nk.AsSpan(0x02, 2));
        var nameLen = BinaryPrimitives.ReadUInt16LittleEndian(nk.AsSpan(0x48, 2));
        if (0x4C + nameLen > nk.Length) return null;
        return (flags & 0x0020) != 0
            ? Encoding.Latin1.GetString(nk, 0x4C, nameLen)
            : Encoding.Unicode.GetString(nk, 0x4C, nameLen);
    }

    private static string? ReadVkString(Stream stream, byte[] vk, ref bool limited)
    {
        var bytes = ReadVkBytes(stream, vk, ref limited);
        if (bytes is null || bytes.Length < 2) return null;
        return Encoding.Unicode.GetString(bytes, 0, bytes.Length - (bytes.Length % 2)).TrimEnd('\0');
    }

    private static byte[]? ReadVkBytes(Stream stream, byte[] vk, ref bool limited)
    {
        var rawLen = BinaryPrimitives.ReadUInt32LittleEndian(vk.AsSpan(0x04, 4));
        if ((rawLen & 0x80000000) != 0)
        {
            var inlineLen = (int)(rawLen & 0x7FFFFFFF);
            if (inlineLen is <= 0 or > 4) return null;
            return vk.AsSpan(0x08, inlineLen).ToArray();
        }
        if (rawLen == 0 || rawLen > 16344) return null;
        var dataOffset = BinaryPrimitives.ReadUInt32LittleEndian(vk.AsSpan(0x08, 4));
        var cell = ReadHiveCell(stream, dataOffset, ref limited);
        if (cell is null) return null;
        var len = Math.Min((int)rawLen, cell.Length);
        return cell.AsSpan(0, len).ToArray();
    }

    private static byte[]? ReadHiveCell(Stream stream, uint cellOffset, ref bool limited)
    {
        if (cellOffset == 0xFFFFFFFF) return null;
        var abs = 0x1000L + cellOffset;
        if (abs < 0x1000L || abs + 8 > stream.Length) { limited = true; return null; }
        stream.Position = abs;
        Span<byte> sizeBuf = stackalloc byte[4];
        if (!ReadExactOrFail(stream, sizeBuf)) { limited = true; return null; }
        var rawSize = BinaryPrimitives.ReadInt32LittleEndian(sizeBuf);
        if (rawSize >= 0) return null;
        var cellSize = -(long)rawSize;
        if (cellSize < 8 || cellSize > 1024 * 1024 || abs + cellSize > stream.Length) { limited = true; return null; }
        var payload = new byte[(int)(cellSize - 4)];
        if (!ReadExactOrFail(stream, payload)) { limited = true; return null; }
        return payload;
    }

    private static bool ReadExactOrFail(Stream stream, Span<byte> buffer)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var read = stream.Read(buffer[total..]);
            if (read == 0) return false;
            total += read;
        }
        return true;
    }
}
