using System.Reflection;
using System.Runtime.InteropServices;
using Fosheptic.Scanner;
using Fosheptic.Scanner.UI;

namespace Fosheptic.Tests;

public sealed class SecurityHardeningTests
{
    [Fact]
    public void All_pinvoke_declarations_in_scanner_assembly_restrict_search_to_system32()
    {
        var assembly = typeof(PrefetchParsing).Assembly;
        const BindingFlags allMembers =
            BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly;

        var violations = new List<string>();
        var pinvokeCount = 0;

        foreach (var type in assembly.GetTypes())
        {
            foreach (var method in type.GetMethods(allMembers))
            {
                var dllImport = method.GetCustomAttribute<DllImportAttribute>();
                if (dllImport is null && (method.Attributes & MethodAttributes.PinvokeImpl) == 0)
                    continue;

                pinvokeCount++;
                var searchPaths = method.GetCustomAttribute<DefaultDllImportSearchPathsAttribute>();
                if (searchPaths is null || searchPaths.Paths != DllImportSearchPath.System32)
                {
                    violations.Add($"{type.FullName}.{method.Name} ({dllImport?.Value ?? "unknown"})");
                }
            }
        }

        Assert.True(pinvokeCount >= 50, $"Expected P/Invoke declarations to be scanned, saw {pinvokeCount}.");
        Assert.Empty(violations);
    }

    [Fact]
    public void Scanner_assembly_pins_default_dll_import_search_paths_to_system32()
    {
        var assembly = typeof(Entry).Assembly;
        var assemblyAttr = assembly.GetCustomAttribute<DefaultDllImportSearchPathsAttribute>();
        Assert.NotNull(assemblyAttr);
        Assert.Equal(DllImportSearchPath.System32, assemblyAttr!.Paths);

        const BindingFlags allMembers =
            BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly;

        var unsafeOverrides = new List<string>();
        foreach (var type in assembly.GetTypes())
        {
            foreach (var method in type.GetMethods(allMembers))
            {
                var dllImport = method.GetCustomAttribute<DllImportAttribute>();
                if (dllImport is null && (method.Attributes & MethodAttributes.PinvokeImpl) == 0)
                    continue;

                var methodAttr = method.GetCustomAttribute<DefaultDllImportSearchPathsAttribute>();
                if (methodAttr is not null && methodAttr.Paths != DllImportSearchPath.System32)
                {
                    unsafeOverrides.Add($"{type.FullName}.{method.Name} ({methodAttr.Paths})");
                }
            }
        }

        Assert.Empty(unsafeOverrides);
    }

    [Fact]
    public void OpenInExplorer_builds_pinned_system_executable_with_argument_list_and_canonical_paths()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"fosh-shell-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var sampleFile = Path.Combine(tempDir, "sample item.txt");
        File.WriteAllText(sampleFile, "ok");

        try
        {
            var expectedExplorer = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "explorer.exe");

            var unnormalizedFile = Path.Combine(tempDir, ".", "..", Path.GetFileName(tempDir), "sample item.txt");
            var filePsi = ShellHelpers.BuildOpenInExplorerStartInfo(unnormalizedFile);
            Assert.NotNull(filePsi);
            Assert.Equal(expectedExplorer, filePsi!.FileName);
            Assert.False(filePsi.UseShellExecute);
            Assert.True(string.IsNullOrEmpty(filePsi.Arguments));
            Assert.Equal([$"/select,{Path.GetFullPath(sampleFile)}"], filePsi.ArgumentList);

            var dirPsi = ShellHelpers.BuildOpenInExplorerStartInfo(Path.Combine(tempDir, "."));
            Assert.NotNull(dirPsi);
            Assert.Equal(expectedExplorer, dirPsi!.FileName);
            Assert.False(dirPsi.UseShellExecute);
            Assert.Equal([Path.GetFullPath(tempDir)], dirPsi.ArgumentList);

            Assert.Null(ShellHelpers.BuildOpenInExplorerStartInfo(null));
            Assert.Null(ShellHelpers.BuildOpenInExplorerStartInfo("   "));
            Assert.Null(ShellHelpers.BuildOpenInExplorerStartInfo($"{sampleFile}\n/cmd"));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Scanner_csproj_excludes_winring0_driver_and_singlefile_selfextract_for_av_reputation()
    {
        var repoRoot = FindRepoRoot();
        var csprojPath = Path.Combine(repoRoot, "scanner", "Fosheptic.Scanner.csproj");
        var csproj = File.ReadAllText(csprojPath);

        Assert.DoesNotContain("LibreHardwareMonitorLib", csproj, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("WinRing0", csproj, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("<PublishSingleFile>false</PublishSingleFile>", csproj, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("<Company>Fosheptic Contributors</Company>", csproj, StringComparison.OrdinalIgnoreCase);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Fosheptic.slnx")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate Fosheptic.slnx.");
    }
}
