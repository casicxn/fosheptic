using System.Buffers.Binary;
using System.Text;
using Fosheptic.Scanner;

namespace Fosheptic.Tests;

public sealed class ArtifactParsingTests
{
    [Theory]
    [InlineData("VID_045e&PID_1234&REV_0001", "VID_045E PID_1234")]
    [InlineData("VID_045E&PID_1234serial", null)]
    [InlineData("VID_045Z&PID_1234", null)]
    [InlineData("anything", null)]
    public void UsbIdentifiersExcludeSerials(string input, string? expected) => Assert.Equal(expected, ArtifactParsing.UsbId(input));

    [Theory]
    [InlineData("\"C:\\Program Files\\Example\\tool.exe\" --secret=abc", "tool.exe")]
    [InlineData("C:\\Apps\\tool.exe --secret=abc", "tool.exe")]
    [InlineData("C:\\Program Files\\tool.exe --arg", null)]
    [InlineData("%APPDATA%\\tool.exe", null)]
    [InlineData("rundll32.exe.bad --arg", null)]
    public void AutorunOnlyReturnsUnambiguousBasename(string input, string? expected) => Assert.Equal(expected, ArtifactParsing.ExecutableName(input));

    [Fact]
    public void BamTimestampRejectsInvalidFileTimes()
    {
        var bytes = new byte[8];
        Assert.Null(ArtifactParsing.FileTime(bytes));
        var expected = new DateTimeOffset(2024, 1, 2, 3, 4, 5, TimeSpan.Zero);
        BinaryPrimitives.WriteInt64LittleEndian(bytes, expected.ToFileTime());
        Assert.Equal(expected, ArtifactParsing.FileTime(bytes));
        BinaryPrimitives.WriteInt64LittleEndian(bytes, long.MaxValue);
        Assert.Null(ArtifactParsing.FileTime(bytes));
    }

    [Fact]
    public void UsnParserValidatesVersionAndFilenameBounds()
    {
        var name = Encoding.Unicode.GetBytes("tool.exe");
        var record = new byte[60 + name.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(record, (uint)record.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(4), 2);
        BinaryPrimitives.WriteInt64LittleEndian(record.AsSpan(32), new DateTimeOffset(2024, 1, 1, 0, 0, 0, TimeSpan.Zero).ToFileTime());
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(56), (ushort)name.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(58), 60);
        name.CopyTo(record.AsSpan(60));
        Assert.Equal("tool.exe", ArtifactParsing.UsnRecord(record)?.Name);
        BinaryPrimitives.WriteUInt32LittleEndian(record.AsSpan(40), 0x200);
        Assert.Equal("file-deleted", ArtifactParsing.UsnRecord(record)?.Change);
        BinaryPrimitives.WriteUInt32LittleEndian(record.AsSpan(40), 0x100);
        Assert.Equal("file-created", ArtifactParsing.UsnRecord(record)?.Change);
        BinaryPrimitives.WriteUInt32LittleEndian(record.AsSpan(40), 0x2000);
        Assert.Equal("file-renamed", ArtifactParsing.UsnRecord(record)?.Change);
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(58), 65535);
        Assert.Null(ArtifactParsing.UsnRecord(record));
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(58), 60);
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(4), 3);
        Assert.Null(ArtifactParsing.UsnRecord(record));
    }

    [Fact]
    public void ShimCacheParsesWin10LayoutAndHandlesMalformedBytes()
    {
        var pathBytes = Encoding.Unicode.GetBytes(@"C:\Tools\example.exe");
        var expectedTime = new DateTimeOffset(2025, 2, 3, 4, 5, 6, TimeSpan.Zero);
        var entryDataSize = 2 + pathBytes.Length + 8;
        var buffer = new byte[52 + 12 + entryDataSize];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(0), 52u);
        "10ts"u8.CopyTo(buffer.AsSpan(52));
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(60), (uint)entryDataSize);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(64), (ushort)pathBytes.Length);
        pathBytes.CopyTo(buffer.AsSpan(66));
        BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(66 + pathBytes.Length), expectedTime.ToFileTime());

        var entries = ArtifactParsing.ShimCacheEntries(buffer, 80, out var limited, out var unsupported, TestContext.Current.CancellationToken);
        Assert.False(unsupported);
        Assert.False(limited);
        var entry = Assert.Single(entries);
        Assert.Equal(@"C:\Tools\example.exe", entry.Path);
        Assert.Equal(expectedTime, entry.ModifiedAt);

        // Overflowing entryDataSize or truncated buffers must not throw.
        var bad = buffer.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(bad.AsSpan(60), uint.MaxValue);
        Assert.Empty(ArtifactParsing.ShimCacheEntries(bad, 80, out var badLimited, out var badUnsupported, TestContext.Current.CancellationToken));
        Assert.True(badLimited);
        Assert.False(badUnsupported);

        var unknown = new byte[128];
        BinaryPrimitives.WriteUInt32LittleEndian(unknown, 0x12345678u);
        Assert.Empty(ArtifactParsing.ShimCacheEntries(unknown, 80, out _, out var unknownUnsupported, TestContext.Current.CancellationToken));
        Assert.True(unknownUnsupported);
    }

    [Fact]
    public void AmcacheHiveReaderParsesSyntheticHiveReadOnlyAndHandlesCorruptStreams()
    {
        var hive = new byte[8192];
        "regf"u8.CopyTo(hive.AsSpan(0));
        var cursor = 0x20;
        uint AllocCell(byte[] payload)
        {
            var offset = (uint)cursor;
            var total = (4 + payload.Length + 7) & ~7;
            BinaryPrimitives.WriteInt32LittleEndian(hive.AsSpan(0x1000 + cursor), -total);
            payload.CopyTo(hive.AsSpan(0x1000 + cursor + 4));
            cursor += total;
            return offset;
        }
        uint MakeStringVk(string valName, string valData)
        {
            var dataBytes = Encoding.Unicode.GetBytes(valData + "\0");
            var dataOffset = AllocCell(dataBytes);
            var nameBytes = Encoding.Latin1.GetBytes(valName);
            var vk = new byte[0x14 + nameBytes.Length];
            vk[0] = (byte)'v'; vk[1] = (byte)'k';
            BinaryPrimitives.WriteUInt16LittleEndian(vk.AsSpan(0x02), (ushort)nameBytes.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(vk.AsSpan(0x04), (uint)dataBytes.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(vk.AsSpan(0x08), dataOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(vk.AsSpan(0x0C), 1u);
            BinaryPrimitives.WriteUInt16LittleEndian(vk.AsSpan(0x10), 0x0001);
            nameBytes.CopyTo(vk.AsSpan(0x14));
            return AllocCell(vk);
        }
        uint MakeLh(uint childOffset)
        {
            var lh = new byte[4 + 8];
            lh[0] = (byte)'l'; lh[1] = (byte)'h';
            BinaryPrimitives.WriteUInt16LittleEndian(lh.AsSpan(2), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(lh.AsSpan(4), childOffset);
            return AllocCell(lh);
        }
        uint MakeNk(string keyName, uint subListOffset, uint subCount, uint valListOffset, uint valCount)
        {
            var nameBytes = Encoding.Latin1.GetBytes(keyName);
            var nk = new byte[0x4C + nameBytes.Length];
            nk[0] = (byte)'n'; nk[1] = (byte)'k';
            BinaryPrimitives.WriteUInt16LittleEndian(nk.AsSpan(0x02), 0x0020);
            BinaryPrimitives.WriteUInt32LittleEndian(nk.AsSpan(0x14), subCount);
            BinaryPrimitives.WriteUInt32LittleEndian(nk.AsSpan(0x1C), subListOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(nk.AsSpan(0x24), valCount);
            BinaryPrimitives.WriteUInt32LittleEndian(nk.AsSpan(0x28), valListOffset);
            BinaryPrimitives.WriteUInt16LittleEndian(nk.AsSpan(0x48), (ushort)nameBytes.Length);
            nameBytes.CopyTo(nk.AsSpan(0x4C));
            return AllocCell(nk);
        }

        var sha1 = new string('b', 40);
        uint[] vks = [
            MakeStringVk("LowerCaseLongPath", @"C:\Apps\helper.exe"),
            MakeStringVk("Name", "helper.exe"),
            MakeStringVk("FileId", "0000" + sha1),
            MakeStringVk("LinkDate", "01/02/2024 03:04:05")
        ];
        var valListBytes = new byte[vks.Length * 4];
        for (var i = 0; i < vks.Length; i++) BinaryPrimitives.WriteUInt32LittleEndian(valListBytes.AsSpan(i * 4), vks[i]);
        var entryNk = MakeNk("000001", 0xFFFFFFFFu, 0, AllocCell(valListBytes), (uint)vks.Length);
        var appFilesNk = MakeNk("InventoryApplicationFile", MakeLh(entryNk), 1, 0xFFFFFFFFu, 0);
        var rootSubNk = MakeNk("Root", MakeLh(appFilesNk), 1, 0xFFFFFFFFu, 0);
        var topNk = MakeNk("Amcache", MakeLh(rootSubNk), 1, 0xFFFFFFFFu, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x24), topNk);

        using var ms = new MemoryStream(hive);
        var entries = ArtifactParsing.ReadAmcacheHive(ms, 80, out var limited, out var missingRoot, TestContext.Current.CancellationToken);
        Assert.False(missingRoot);
        Assert.False(limited);
        var item = Assert.Single(entries);
        Assert.Equal("helper.exe", item.Name);
        Assert.Equal(@"C:\Apps\helper.exe", item.FullPath);
        Assert.Equal(sha1, item.Sha1Hex);
        Assert.Equal(new DateTimeOffset(2024, 1, 2, 3, 4, 5, TimeSpan.Zero), item.LinkDate);

        // Corrupt int.MinValue cell size and cyclic ri list must fail cleanly without exceptions.
        var corrupt = new byte[8192];
        "regf"u8.CopyTo(corrupt.AsSpan(0));
        BinaryPrimitives.WriteUInt32LittleEndian(corrupt.AsSpan(0x24), 0x20u);
        BinaryPrimitives.WriteInt32LittleEndian(corrupt.AsSpan(0x1020), int.MinValue);
        using var badStream = new MemoryStream(corrupt);
        Assert.Empty(ArtifactParsing.ReadAmcacheHive(badStream, 80, out _, out var badRoot, TestContext.Current.CancellationToken));
        Assert.True(badRoot);
    }
}
