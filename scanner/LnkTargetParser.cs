using System.Buffers.Binary;
using System.Text;

namespace Fosheptic.Scanner;

internal static class LnkTargetParser
{
    /// <summary>
    /// Parses a Windows Shell Link (.lnk) binary span to extract its target path and VolumeID DriveType.
    /// </summary>
    internal static (string? TargetPath, uint? VolumeDriveType) Parse(ReadOnlySpan<byte> data)
    {
        if (data.Length < 76 || BinaryPrimitives.ReadUInt32LittleEndian(data) != 0x4C) return (null, null);

        var flags = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(0x14, 4));
        var pos = 76;
        uint? volumeDriveType = null;
        if ((flags & 0x01) != 0)
        {
            if (pos + 2 <= data.Length)
            {
                var idListSize = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pos, 2));
                pos = pos + 2 + idListSize <= data.Length ? pos + 2 + idListSize : 76;
            }
        }

        if ((flags & 0x02) != 0 && pos + 28 <= data.Length)
        {
            var infoSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos, 4));
            var headerSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos + 4, 4));
            var infoFlags = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos + 8, 4));
            if (infoSize >= 28 && (ulong)pos + infoSize <= (ulong)data.Length)
            {
                var info = data.Slice(pos, (int)infoSize);
                if ((infoFlags & 0x02) != 0 && (infoFlags & 0x01) == 0)
                    return (null, 4u); // CommonNetworkRelativeLink -> remote share, never misclassify WorkingDir/Icon

                if ((infoFlags & 0x01) != 0)
                {
                    var volumeIdOffset = BinaryPrimitives.ReadUInt32LittleEndian(info.Slice(12, 4));
                    if (volumeIdOffset >= 28 && (ulong)volumeIdOffset + 8 <= (ulong)info.Length)
                    {
                        var volSize = BinaryPrimitives.ReadUInt32LittleEndian(info.Slice((int)volumeIdOffset, 4));
                        if (volSize >= 12)
                            volumeDriveType = BinaryPrimitives.ReadUInt32LittleEndian(info.Slice((int)volumeIdOffset + 4, 4));
                    }

                    if (headerSize >= 36 && info.Length >= 36)
                    {
                        var uBase = ReadNullTerminatedUtf16(info, BinaryPrimitives.ReadUInt32LittleEndian(info.Slice(28, 4)));
                        var uSuffix = ReadNullTerminatedUtf16(info, BinaryPrimitives.ReadUInt32LittleEndian(info.Slice(32, 4)));
                        var uPath = CombineLnkPath(uBase, uSuffix);
                        if (IsValidExtractedLnkPath(uPath)) return (uPath, volumeDriveType);
                    }

                    var aBase = ReadNullTerminatedLatin1(info, BinaryPrimitives.ReadUInt32LittleEndian(info.Slice(16, 4)));
                    var aSuffix = ReadNullTerminatedLatin1(info, BinaryPrimitives.ReadUInt32LittleEndian(info.Slice(24, 4)));
                    var aPath = CombineLnkPath(aBase, aSuffix);
                    if (IsValidExtractedLnkPath(aPath)) return (aPath, volumeDriveType);
                }

                // If LinkInfo explicitly pointed to a non-local target (e.g. UNC), do not leak IconLocation/WorkingDir.
                if ((infoFlags & 0x02) != 0)
                    return (null, volumeDriveType ?? 4u);
            }
        }

        // Fallback scan after the 76-byte SHLLINK header for embedded UTF-16LE or ASCII X:\... paths.
        for (var i = 76; i < data.Length - 2; i++)
        {
            if (i + 5 < data.Length &&
                char.IsAsciiLetter((char)data[i]) && data[i + 1] == 0 &&
                data[i + 2] == (byte)':' && data[i + 3] == 0 &&
                data[i + 4] == (byte)'\\' && data[i + 5] == 0 &&
                (i < 78 || data[i - 1] != 0 || !char.IsAsciiLetterOrDigit((char)data[i - 2])))
            {
                var candidate = ReadBoundedUtf16Path(data[i..]);
                if (IsValidExtractedLnkPath(candidate)) return (candidate, volumeDriveType);
            }
            if (char.IsAsciiLetter((char)data[i]) &&
                data[i + 1] == (byte)':' &&
                data[i + 2] == (byte)'\\' &&
                (i == 76 || !char.IsAsciiLetterOrDigit((char)data[i - 1])))
            {
                var candidate = ReadBoundedAsciiPath(data[i..]);
                if (IsValidExtractedLnkPath(candidate)) return (candidate, volumeDriveType);
            }
        }
        return (null, volumeDriveType);
    }

    private static string? ReadNullTerminatedUtf16(ReadOnlySpan<byte> span, uint offset)
    {
        if (offset == 0 || offset >= (uint)span.Length) return null;
        var slice = span[(int)offset..];
        var chars = Math.Min(slice.Length / 2, 513);
        var len = 0;
        while (len < chars)
        {
            var ch = BinaryPrimitives.ReadUInt16LittleEndian(slice.Slice(len * 2, 2));
            if (ch == 0) break;
            len++;
        }
        return len is > 0 and <= 512 ? Encoding.Unicode.GetString(slice[..(len * 2)]) : null;
    }

    private static string? ReadNullTerminatedLatin1(ReadOnlySpan<byte> span, uint offset)
    {
        if (offset == 0 || offset >= (uint)span.Length) return null;
        var slice = span[(int)offset..];
        var len = slice.IndexOf((byte)0);
        if (len < 0) len = slice.Length;
        return len is > 0 and <= 512 ? Encoding.Latin1.GetString(slice[..len]) : null;
    }

    private static string? ReadBoundedUtf16Path(ReadOnlySpan<byte> slice)
    {
        var maxChars = Math.Min(slice.Length / 2, 512);
        var len = 0;
        while (len < maxChars)
        {
            var ch = (char)BinaryPrimitives.ReadUInt16LittleEndian(slice.Slice(len * 2, 2));
            if (ch == '\0' || char.IsControl(ch) || ch is '<' or '>' or '"' or '|' or '*' or '?') break;
            len++;
        }
        return len >= 3 ? Encoding.Unicode.GetString(slice[..(len * 2)]) : null;
    }

    private static string? ReadBoundedAsciiPath(ReadOnlySpan<byte> slice)
    {
        var max = Math.Min(slice.Length, 512);
        var len = 0;
        while (len < max)
        {
            var b = slice[len];
            if (b is < 0x20 or >= 0x7F || b is (byte)'<' or (byte)'>' or (byte)'"' or (byte)'|' or (byte)'*' or (byte)'?') break;
            len++;
        }
        return len >= 3 ? Encoding.ASCII.GetString(slice[..len]) : null;
    }

    private static string? CombineLnkPath(string? basePath, string? suffix)
    {
        if (string.IsNullOrEmpty(basePath)) return null;
        if (string.IsNullOrEmpty(suffix)) return basePath;
        return basePath.EndsWith('\\') || suffix.StartsWith('\\')
            ? basePath.TrimEnd('\\') + "\\" + suffix.TrimStart('\\')
            : basePath + "\\" + suffix;
    }

    private static bool IsValidExtractedLnkPath(string? path) =>
        path is { Length: >= 3 and <= 512 } &&
        char.IsAsciiLetter(path[0]) &&
        path[1] == ':' &&
        path[2] == '\\' &&
        !path.Any(char.IsControl);
}
