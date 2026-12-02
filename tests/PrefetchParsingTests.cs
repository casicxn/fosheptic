using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Fosheptic.Scanner;

namespace Fosheptic.Tests;

public sealed class PrefetchParsingTests
{
    [DllImport("ntdll.dll")]
    private static extern int RtlGetCompressionWorkSpaceSize(ushort format, out uint compressSize, out uint fragmentSize);
    [DllImport("ntdll.dll")]
    private static extern int RtlCompressBuffer(ushort format, byte[] input, uint inputSize, byte[] output,
        uint outputSize, uint chunkSize, out uint finalSize, byte[] workspace);

    [Fact]
    public void NativeCompressedMamRoundTripsSyntheticPrefetch()
    {
        if (!OperatingSystem.IsWindows()) return;
        var input = new byte[304];
        BinaryPrimitives.WriteUInt32LittleEndian(input, 30);
        "SCCA"u8.CopyTo(input.AsSpan(4));
        BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(12), (uint)input.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(84), 304);
        var time = new DateTimeOffset(2024, 2, 3, 4, 5, 6, TimeSpan.Zero);
        BinaryPrimitives.WriteInt64LittleEndian(input.AsSpan(128), time.ToFileTime());
        BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(208), 27);
        Assert.Equal(0, RtlGetCompressionWorkSpaceSize(4, out var workspaceSize, out _));
        Assert.InRange(workspaceSize, 1u, (uint)PrefetchParsing.MaxBytes);
        var compressed = new byte[8192];
        Assert.Equal(0, RtlCompressBuffer(4, input, (uint)input.Length, compressed, (uint)compressed.Length,
            4096, out var compressedSize, new byte[(int)workspaceSize]));
        Assert.InRange(compressedSize, 1u, (uint)compressed.Length);
        var mam = new byte[8 + (int)compressedSize];
        mam[0] = 0x4d; mam[1] = 0x41; mam[2] = 0x4d; mam[3] = 4;
        BinaryPrimitives.WriteUInt32LittleEndian(mam.AsSpan(4), (uint)input.Length);
        compressed.AsSpan(0, (int)compressedSize).CopyTo(mam.AsSpan(8));
        Assert.Equal((time, 27u), PrefetchParsing.Parse(mam));
    }

    [Theory]
    [InlineData(17, 152, 120, 144)]
    [InlineData(23, 240, 128, 152)]
    [InlineData(26, 304, 128, 208)]
    [InlineData(30, 304, 128, 208)]
    [InlineData(30, 296, 128, 200)]
    public void ParsesDocumentedLayouts(uint version, int size, int timeOffset, int countOffset)
    {
        var bytes = new byte[size];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, version);
        "SCCA"u8.CopyTo(bytes.AsSpan(4));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(12), (uint)size);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(84), (uint)size);
        var time = new DateTimeOffset(2024, 2, 3, 4, 5, 6, TimeSpan.Zero);
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(timeOffset), time.ToFileTime());
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(countOffset), 23);
        Assert.Equal((time, 23u), PrefetchParsing.ParseUncompressed(bytes));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(12), (uint)size + 1);
        Assert.Null(PrefetchParsing.ParseUncompressed(bytes));
    }

    [Fact]
    public void RejectsUnknownOrMalformedFormats()
    {
        Assert.Null(PrefetchParsing.Parse([]));
        Assert.Null(PrefetchParsing.Parse([0x4d, 0x41, 0x4d, 0x84, 1, 0, 0, 0]));
        Assert.Null(PrefetchParsing.Parse([0x4d, 0x41, 0x4d, 0x04, 0xff, 0xff, 0xff, 0xff, 0]));
        var bytes = new byte[304];
        "SCCA"u8.CopyTo(bytes.AsSpan(4));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, 31);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(12), 304);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(84), 296);
        Assert.Null(PrefetchParsing.ParseUncompressed(bytes));
    }
}
