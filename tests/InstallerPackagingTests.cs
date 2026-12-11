namespace Fosheptic.Tests;

public sealed class InstallerPackagingTests
{
    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Fosheptic.slnx")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("Could not locate Fosheptic.slnx.");
    }

    [Fact]
    public void Inno_setup_script_and_release_workflow_match_installer_contract()
    {
        var root = FindRepoRoot();
        var issPath = Path.Combine(root, "installer", "Fosheptic.iss");
        var releaseYmlPath = Path.Combine(root, ".github", "workflows", "release.yml");
        var gitignorePath = Path.Combine(root, ".gitignore");

        Assert.True(File.Exists(issPath), "Missing installer/Fosheptic.iss");
        Assert.True(File.Exists(Path.Combine(root, "LICENSE")), "Missing LICENSE");
        Assert.True(File.Exists(Path.Combine(root, "scanner", "assets", "brand-f.ico")), "Missing brand-f.ico");

        var iss = File.ReadAllText(issPath);
        Assert.Contains(@"#define MyAppVersion ""1.1.4""", iss, StringComparison.Ordinal);
        Assert.Contains(@"DefaultDirName={autopf}\Fosheptic", iss, StringComparison.Ordinal);

        var buildProps = File.ReadAllText(Path.Combine(root, "Directory.Build.props"));
        Assert.Contains(@"<Version>1.1.4</Version>", buildProps, StringComparison.Ordinal);
        Assert.Contains(@"PrivilegesRequired=admin", iss, StringComparison.Ordinal);
        Assert.Contains(@"ArchitecturesAllowed=x64compatible", iss, StringComparison.Ordinal);
        Assert.Contains(@"Compression=lzma2/ultra64", iss, StringComparison.Ordinal);
        Assert.Contains(@"LicenseFile=..\LICENSE", iss, StringComparison.Ordinal);
        Assert.Contains(@"SetupIconFile=..\scanner\assets\brand-f.ico", iss, StringComparison.Ordinal);
        Assert.Contains(@"FOSHEPTIC.exe", iss, StringComparison.Ordinal);
        Assert.Contains(@"Name: ""english""", iss, StringComparison.Ordinal);
        Assert.Contains(@"Name: ""turkish""", iss, StringComparison.Ordinal);
        Assert.Contains(@"{autodesktop}\{#MyAppName}", iss, StringComparison.Ordinal);
        Assert.Contains(@"OutputBaseFilename=Fosheptic-Setup-{#MyAppVersion}", iss, StringComparison.Ordinal);

        var releaseYml = File.ReadAllText(releaseYmlPath);
        Assert.Contains("-RequireInstaller", releaseYml, StringComparison.Ordinal);
        Assert.Contains("artifacts/release/Fosheptic-Setup-*.exe", releaseYml, StringComparison.Ordinal);
        Assert.Contains("artifacts/release/SHA256SUMS.txt", releaseYml, StringComparison.Ordinal);
        Assert.DoesNotContain("artifacts/release/FOSHEPTIC.exe", releaseYml, StringComparison.Ordinal);

        var gitignore = File.ReadAllText(gitignorePath);
        Assert.Contains("*.exe", gitignore, StringComparison.Ordinal);
        Assert.Contains("artifacts/", gitignore, StringComparison.Ordinal);
        Assert.Contains("shellexec", iss, StringComparison.Ordinal);
        Assert.Contains("skipifnotsilent", iss, StringComparison.Ordinal);
    }
}
