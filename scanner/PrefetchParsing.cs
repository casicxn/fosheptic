using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Fosheptic.Scanner;

// Layouts: libscca Windows Prefetch File format, header and file-information sections.
internal static class PrefetchParsing
{
    internal const int MaxBytes = 8 * 1024 * 1024;
    [DllImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RtlGetCompressionWorkSpaceSize(ushort format, out uint compressSize, out uint fragmentSize);
    [DllImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RtlDecompressBufferEx(ushort format, byte[] output, uint outputSize,
        byte[] input, uint inputSize, out uint finalSize, byte[] workspace);

    internal static (DateTimeOffset LastRun, uint RunCount)? Parse(byte[] bytes)
    {
        if (bytes.Length < 8 || bytes.Length > MaxBytes) return null;
        if (bytes.AsSpan(0, 4).SequenceEqual(new byte[] { 0x4d, 0x41, 0x4d, 0x04 }))
        {
            var size = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(4));
            if (size < 152 || size > MaxBytes || bytes.Length == 8) return null;
            try
            {
                const ushort xpressHuffman = 4;
                if (RtlGetCompressionWorkSpaceSize(xpressHuffman, out _, out var workspaceSize) != 0 ||
                    workspaceSize == 0 || workspaceSize > MaxBytes) return null;
                var output = new byte[(int)size];
                var compressed = bytes.AsSpan(8).ToArray();
                var workspace = new byte[(int)workspaceSize];
                if (RtlDecompressBufferEx(xpressHuffman, output, size, compressed, (uint)compressed.Length,
                    out var actual, workspace) != 0 || actual != size) return null;
                bytes = output;
            }
            catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException) { return null; }
        }
        return ParseUncompressed(bytes);
    }

    internal static (DateTimeOffset LastRun, uint RunCount)? ParseUncompressed(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 152 || bytes.Length > MaxBytes || !bytes.Slice(4, 4).SequenceEqual("SCCA"u8) ||
            BinaryPrimitives.ReadUInt32LittleEndian(bytes[12..]) != bytes.Length) return null;
        var version = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        var metricsOffset = BinaryPrimitives.ReadUInt32LittleEndian(bytes[84..]);
        int timeOffset, countOffset, minimum;
        switch (version, metricsOffset)
        {
            case (17, 152): timeOffset = 120; countOffset = 144; minimum = 152; break;
            case (23, 240): timeOffset = 128; countOffset = 152; minimum = 240; break;
            case (26, 304): timeOffset = 128; countOffset = 208; minimum = 304; break;
            case (30, 304): timeOffset = 128; countOffset = 208; minimum = 304; break;
            case (30, 296): timeOffset = 128; countOffset = 200; minimum = 296; break;
            // v31 resemblance is not a sufficient guarantee of layout.
            default: return null;
        }
        if (bytes.Length < minimum) return null;
        var time = ArtifactParsing.FileTime(bytes.Slice(timeOffset, 8));
        return time is null ? null : (time.Value, BinaryPrimitives.ReadUInt32LittleEndian(bytes[countOffset..]));
    }
}
