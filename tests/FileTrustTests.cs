using System.IO;
using Fosheptic.Scanner;

namespace Fosheptic.Foundation.Tests;

public sealed class FileTrustTests
{
    [Fact]
    public void CheckDetailed_HandlesCatalogSignedAndUnsignedFilesWithoutHeapCorruption()
    {
        if (!OperatingSystem.IsWindows()) return;

        var catalogSigned = Path.Combine(Environment.SystemDirectory, "wdmaud2.drv");
        if (File.Exists(catalogSigned))
        {
            var (status, _) = FileTrust.CheckDetailed(catalogSigned);
            Assert.Equal("trusted-offline", status);
        }

        var tempFile = Path.Combine(Path.GetTempPath(), $"fosheptic-unsigned-{Guid.NewGuid():N}.dll");
        File.Copy(typeof(FileTrustTests).Assembly.Location, tempFile, overwrite: true);
        try
        {
            var (status, signer) = FileTrust.CheckDetailed(tempFile);
            Assert.Equal("unsigned", status);
            Assert.Null(signer);
        }
        finally
        {
            try { File.Delete(tempFile); } catch { }
        }
    }
}
