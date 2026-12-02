using Fosheptic.Scanner;

namespace Fosheptic.Tests;

public sealed class ScannerFileSelectionTests
{
    [Fact]
    public void LocalRootRejectsTraversalAndUncPaths()
    {
        var root = Path.Combine(Path.GetTempPath(), "SampleApp");
        Assert.True(FileSelection.IsWithinLocalRoot(Path.Combine(root, "plugins", "helper.dll"), root));
        Assert.False(FileSelection.IsWithinLocalRoot(Path.Combine(root, "..", "other.dll"), root));
        Assert.False(FileSelection.IsWithinLocalRoot(@"\\server\share\helper.dll", @"\\server\share"));
    }

    [Fact]
    public void BudgetCapsReadLengthAtRemainingBytes()
    {
        Assert.Equal(4, FileSelection.AllowedRead(10, 6, 8));
        Assert.Equal(0, FileSelection.AllowedRead(10, 12, 8));
    }
}
