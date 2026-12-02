using Fosheptic.Scanner.Analysis;

namespace Fosheptic.Tests;

public sealed class ForensicIntelDbTests
{
    [Fact]
    public void Offline_signature_database_and_manual_guide_are_populated_and_searchable()
    {
        Assert.True(ForensicIntelDb.AllSignatures.Count >= 40);
        Assert.NotEmpty(ForensicIntelDb.CategoryLabels);
        Assert.NotEmpty(ForensicIntelDb.DualUseCatalog);
        Assert.NotEmpty(ForensicIntelDb.ManualGuideSteps);

        var xenosMatches = ForensicIntelDb.SearchSignatures("xenos", category: null);
        Assert.Contains(xenosMatches, s => s.Id == "xenos");

        var categoryMatches = ForensicIntelDb.SearchSignatures(null, category: "injector-memory");
        Assert.NotEmpty(categoryMatches);
        Assert.All(categoryMatches, s => Assert.Equal("injector-memory", s.Category));
    }

    [Fact]
    public void BuildVerificationCommands_generates_safe_local_commands_for_standard_and_device_paths()
    {
        var cmds = ForensicIntelDb.BuildVerificationCommands(@"C:\Users\player\Downloads\tool.exe", "tool.exe");
        Assert.False(cmds.IsDevicePath);
        Assert.Contains("explorer.exe", cmds.ExplorerCommand ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Get-AuthenticodeSignature", cmds.PowerShellCommand ?? "", StringComparison.OrdinalIgnoreCase);
        Assert.Contains("fsutil usn", cmds.UsnQueryCommand ?? "", StringComparison.OrdinalIgnoreCase);

        var devCmds = ForensicIntelDb.BuildVerificationCommands(@"\Device\HarddiskVolume3\Temp\tool.exe", "tool.exe");
        Assert.True(devCmds.IsDevicePath);
    }
}
