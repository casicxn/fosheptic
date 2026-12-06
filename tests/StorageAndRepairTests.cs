using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Tests;

public sealed class StorageAndRepairTests
{
    private static string CreateTempDir(string prefix)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void SafeDeleteDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
        catch
        {
            // Best-effort cleanup for temp directories.
        }
    }

    [Fact]
    public async Task DuplicateFinder_groups_exact_duplicates_separates_16kb_prefix_collisions_and_protects_last_copy()
    {
        var ct = TestContext.Current.CancellationToken;
        var root = CreateTempDir("FoshepticDupTest");
        try
        {
            var subA = Directory.CreateDirectory(Path.Combine(root, "A")).FullName;
            var subB = Directory.CreateDirectory(Path.Combine(root, "B")).FullName;

            // Create 20KB payload (> 16KB partial hash window)
            var sharedPrefix = new byte[20 * 1024];
            new Random(42).NextBytes(sharedPrefix);

            var dup1 = Path.Combine(subA, "video_copy1.bin");
            var dup2 = Path.Combine(subB, "video_copy2.bin");
            await File.WriteAllBytesAsync(dup1, sharedPrefix, ct);
            await File.WriteAllBytesAsync(dup2, sharedPrefix, ct);

            // Same size & same first 16KB, different last byte -> must NOT be grouped as duplicate
            var nearDupBytes = (byte[])sharedPrefix.Clone();
            nearDupBytes[^1] ^= 0xFF;
            var nearDup = Path.Combine(subB, "near_duplicate.bin");
            await File.WriteAllBytesAsync(nearDup, nearDupBytes, ct);

            // Unique smaller file
            var unique = Path.Combine(subA, "unique.bin");
            await File.WriteAllBytesAsync(unique, new byte[4096], ct);

            var recycledPaths = new List<string>();
            var analyzer = new DiskAndDuplicateAnalyzer(path =>
            {
                recycledPaths.Add(path);
                return new FindingCleanResult(true, "Moved to Recycle Bin", path);
            });

            var result = await analyzer.FindDuplicatesAsync(root, minFileSizeBytes: 1024, cancellationToken: ct);

            Assert.False(result.Cancelled);
            Assert.Single(result.Groups);
            var group = result.Groups[0];
            Assert.Equal(2, group.Files.Count);
            Assert.Equal(sharedPrefix.Length, group.FileSizeBytes);
            Assert.Equal(sharedPrefix.Length, group.ReclaimableBytes);
            Assert.Contains(group.Files, f => f.Path.Equals(dup1, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(group.Files, f => f.Path.Equals(dup2, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(group.Files, f => f.Path.Equals(nearDup, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(1, group.Files.Count(f => f.IsRecommendedKeep));

            // Attempt to delete BOTH copies -> safety guard must preserve the recommended keep copy
            var cleanResult = analyzer.MoveSelectedDuplicatesToRecycleBin(
                result.Groups,
                [dup1, dup2]);

            Assert.Equal(1, cleanResult.MovedCount);
            Assert.Single(recycledPaths);
            var keptPath = group.Files.Single(f => f.IsRecommendedKeep).Path;
            Assert.DoesNotContain(keptPath, recycledPaths, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            SafeDeleteDir(root);
        }
    }

    [Fact]
    public async Task FolderAnalyzer_aggregates_folder_sizes_filters_by_threshold_and_category_and_supports_cancel()
    {
        var ct = TestContext.Current.CancellationToken;
        var root = CreateTempDir("FoshepticDiskTest");
        try
        {
            var mediaDir = Directory.CreateDirectory(Path.Combine(root, "Media")).FullName;
            var nestedDir = Directory.CreateDirectory(Path.Combine(mediaDir, "Clips")).FullName;
            var docsDir = Directory.CreateDirectory(Path.Combine(root, "Docs")).FullName;

            await File.WriteAllBytesAsync(Path.Combine(nestedDir, "clip.mp4"), new byte[6000], ct);
            await File.WriteAllBytesAsync(Path.Combine(mediaDir, "archive.zip"), new byte[3000], ct);
            await File.WriteAllBytesAsync(Path.Combine(docsDir, "small.txt"), new byte[200], ct);

            var analyzer = new DiskAndDuplicateAnalyzer();

            // All categories >= 2500 bytes
            var allResult = await analyzer.AnalyzeAsync(
                root,
                largeFileThresholdBytes: 2500,
                categoryFilter: LargeFileCategory.All,
                cancellationToken: ct);

            Assert.False(allResult.Cancelled);
            Assert.Equal(3, allResult.TotalScannedFiles);
            Assert.Equal(9200, allResult.TotalScannedBytes);
            Assert.Equal(2, allResult.LargeFiles.Count);
            Assert.Equal("Media", allResult.LargestFolders[0].Name);
            Assert.Equal(9000, allResult.LargestFolders[0].SizeBytes);

            // Videos filter only
            var videoResult = await analyzer.AnalyzeAsync(
                root,
                largeFileThresholdBytes: 2500,
                categoryFilter: LargeFileCategory.Videos,
                cancellationToken: ct);

            Assert.Single(videoResult.LargeFiles);
            Assert.Equal("clip.mp4", videoResult.LargeFiles[0].Name);
            Assert.Equal(LargeFileCategory.Videos, videoResult.LargeFiles[0].Category);

            // Pre-cancelled token
            using var cts = new CancellationTokenSource();
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                analyzer.AnalyzeAsync(root, cancellationToken: cts.Token));
        }
        finally
        {
            SafeDeleteDir(root);
        }
    }

    [Fact]
    public async Task ProtectedAppxGuard_blocks_store_defender_webview2_shell_calculator_and_allows_bloatware()
    {
        var ct = TestContext.Current.CancellationToken;
        var protectedPackages = new[]
        {
            "Microsoft.WindowsStore",
            "Microsoft.StorePurchaseApp_123.0.0.0_x64__8wekyb3d8bbwe",
            "Microsoft.SecHealthUI",
            "Microsoft.Windows.SecHealthUI_10.0.0.0_neutral__cw5n1h2txyewy",
            "Microsoft.WebView2Runtime_1.0_x64__8wekyb3d8bbwe",
            "Microsoft.Win32WebViewHost",
            "Microsoft.Windows.ShellExperienceHost",
            "Microsoft.Windows.StartMenuExperienceHost",
            "Microsoft.WindowsCalculator_11.2405.2.0_x64__8wekyb3d8bbwe"
        };

        foreach (var pkg in protectedPackages)
        {
            Assert.True(BloatwareAndTasksManager.IsProtectedSystemAppx(pkg, out var reason), $"Expected protected: {pkg}");
            Assert.False(string.IsNullOrWhiteSpace(reason));
        }

        Assert.False(BloatwareAndTasksManager.IsProtectedSystemAppx("Clipchamp.Clipchamp", out _));
        Assert.False(BloatwareAndTasksManager.IsProtectedSystemAppx("king.com.CandyCrushSaga_1.0_x86__kgqvnymyfvs32", out _));

        var backupDir = CreateTempDir("FoshepticBloatBackup");
        try
        {
            var backupPath = Path.Combine(backupDir, "backup.json");
            var manager = new BloatwareAndTasksManager(backupPath);

            // RemoveAppxPackageAsync must reject protected package immediately
            var blocked = await manager.RemoveAppxPackageAsync(
                "Microsoft.WindowsCalculator_11.2405.2.0_x64__8wekyb3d8bbwe",
                "Microsoft.WindowsCalculator",
                ct);
            Assert.False(blocked.Success);
            Assert.Contains("ProtectedSystem", blocked.Message, StringComparison.OrdinalIgnoreCase);

            // Verify JSON parsing and backup persistence
            var parsedAppx = BloatwareAndTasksManager.ParseAppxJson(
                """[{"Name":"Microsoft.WindowsStore","PackageFullName":"Microsoft.WindowsStore_1_x64__8wekyb3d8bbwe","Publisher":"CN=Microsoft","Version":"1.0","IsFramework":false},{"Name":"Clipchamp.Clipchamp","PackageFullName":"Clipchamp.Clipchamp_2_x64__yxz26nhyzhsrt","Publisher":"CN=Clipchamp","Version":"2.0","IsFramework":false}]""");
            Assert.Equal(2, parsedAppx.Count);
            Assert.Contains(parsedAppx, p => p.Name == "Microsoft.WindowsStore" && p.IsProtectedSystem);
            Assert.Contains(parsedAppx, p => p.Name == "Clipchamp.Clipchamp" && !p.IsProtectedSystem);

            manager.RecordTaskBackup(@"\Vendor\TelemetryTask", wasEnabled: true);
            manager.RecordContextMenuBackup("HKCU:test", "{11111111-1111-1111-1111-111111111111}", "HKCU", wasEnabled: true);

            var reloaded = manager.LoadBackup();
            Assert.Single(reloaded.Tasks);
            Assert.Single(reloaded.ContextMenuExtensions);
            Assert.Equal(@"\Vendor\TelemetryTask", reloaded.Tasks[0].FullName);
        }
        finally
        {
            SafeDeleteDir(backupDir);
        }
    }

    [Fact]
    public void DeepSystemCleaner_discovers_and_safely_cleans_shader_caches_and_rejects_arbitrary_paths()
    {
        var tempRoot = CreateTempDir("FoshepticShaderTest");
        try
        {
            var localApp = Path.Combine(tempRoot, "LocalAppData");
            var programData = Path.Combine(tempRoot, "ProgramData");
            var winDir = Path.Combine(tempRoot, "Windows");
            var userProfile = Path.Combine(tempRoot, "UserProfile");

            var nvDx = Directory.CreateDirectory(Path.Combine(localApp, "NVIDIA", "DXCache")).FullName;
            var amdDx = Directory.CreateDirectory(Path.Combine(localApp, "AMD", "DxCache")).FullName;
            var intelSc = Directory.CreateDirectory(Path.Combine(localApp, "Intel", "ShaderCache")).FullName;
            var d3d = Directory.CreateDirectory(Path.Combine(localApp, "D3DSCache")).FullName;
            var wuDownload = Directory.CreateDirectory(Path.Combine(winDir, "SoftwareDistribution", "Download")).FullName;

            File.WriteAllBytes(Path.Combine(nvDx, "shader1.bin"), new byte[1024]);
            File.WriteAllBytes(Path.Combine(amdDx, "shader2.bin"), new byte[2048]);
            File.WriteAllBytes(Path.Combine(intelSc, "shader3.bin"), new byte[512]);
            File.WriteAllBytes(Path.Combine(d3d, "d3d.bin"), new byte[256]);
            File.WriteAllBytes(Path.Combine(wuDownload, "update.cab"), new byte[4096]);

            var cleaner = new DeepSystemCleanerAndRepair(
                localAppDataOverride: localApp,
                programDataOverride: programData,
                windowsDirOverride: winDir,
                userProfileOverride: userProfile);

            var preview = cleaner.PreviewTargets();
            Assert.Equal(5, preview.Count);
            Assert.Contains(preview, t => t.Id == "gpu-nvidia-dxcache" && t.SizeBytes == 1024);
            Assert.Contains(preview, t => t.Id == "gpu-amd-dxcache" && t.SizeBytes == 2048);
            Assert.Contains(preview, t => t.Id == "gpu-intel-shadercache" && t.SizeBytes == 512);
            Assert.Contains(preview, t => t.Id == "gpu-directx-d3dscache" && t.SizeBytes == 256);
            Assert.Contains(preview, t => t.Id == "win-update-download" && t.SizeBytes == 4096);

            // Safety path checks
            Assert.False(DeepSystemCleanerAndRepair.IsSafeDeepCleanPath(@"C:\Windows\System32"));
            Assert.False(DeepSystemCleanerAndRepair.IsSafeDeepCleanPath(Path.Combine(userProfile, "Documents")));
            Assert.True(DeepSystemCleanerAndRepair.IsSafeDeepCleanPath(nvDx));

            // Clean only NVIDIA & DirectX shader caches
            var cleanRes = cleaner.CleanTargets(["gpu-nvidia-dxcache", "gpu-directx-d3dscache"]);
            Assert.Equal(2, cleanRes.DeletedFiles);
            Assert.Equal(1280, cleanRes.FreedBytes);
            Assert.False(File.Exists(Path.Combine(nvDx, "shader1.bin")));
            Assert.True(File.Exists(Path.Combine(amdDx, "shader2.bin")));
        }
        finally
        {
            SafeDeleteDir(tempRoot);
        }
    }

    [Fact]
    public void PersistenceAndHijackCleaner_DetectBrowserShortcutHijacks_skips_missing_and_inaccessible_dirs_without_throwing()
    {
        var tempRoot = CreateTempDir("FoshepticShortcutTest");
        try
        {
            var cleaner = new PersistenceAndHijackCleaner();
            var missingDir = Path.Combine(tempRoot, "DoesNotExist", "Programlar");
            var emptyDir = Directory.CreateDirectory(Path.Combine(tempRoot, "EmptyShortcuts")).FullName;

            var findings = cleaner.DetectBrowserShortcutHijacks([missingDir, emptyDir]);
            Assert.Empty(findings);
        }
        finally
        {
            SafeDeleteDir(tempRoot);
        }
    }

    [Fact]
    public void ProtectedAppxAndContextMenuGuard_blocks_windows_publisher_guid_nonremovable_system_signature_and_shell32()
    {
        // GUID short name, CN=Microsoft Windows publisher, NonRemovable, SignatureKind=System
        const string json = """
        [
          {"Name":"E2A4F912-2574-4A75-9BB0-0D023378592B","PackageFullName":"E2A4F912-2574-4A75-9BB0-0D023378592B_10.0.0.0_neutral__cw5n1h2txyewy","Publisher":"CN=Microsoft Corporation","Version":"10.0","IsFramework":false,"NonRemovable":false,"SignatureKind":"Store"},
          {"Name":"Microsoft.6365217CE6EB4","PackageFullName":"Microsoft.6365217CE6EB4_10.0.0.0_x64__8wekyb3d8bbwe","Publisher":"CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US","Version":"10.0","IsFramework":false,"NonRemovable":false,"SignatureKind":"Store"},
          {"Name":"Contoso.NonRemovableApp","PackageFullName":"Contoso.NonRemovableApp_1.0_x64__abc","Publisher":"CN=Contoso","Version":"1.0","IsFramework":false,"NonRemovable":true,"SignatureKind":"Store"},
          {"Name":"Contoso.SystemSigned","PackageFullName":"Contoso.SystemSigned_1.0_x64__abc","Publisher":"CN=Contoso","Version":"1.0","IsFramework":false,"NonRemovable":false,"SignatureKind":"System"},
          {"Name":"Contoso.UserBloat","PackageFullName":"Contoso.UserBloat_1.0_x64__abc","Publisher":"CN=Contoso","Version":"1.0","IsFramework":false,"NonRemovable":false,"SignatureKind":"Store"}
        ]
        """;

        var parsed = BloatwareAndTasksManager.ParseAppxJson(json);
        Assert.Equal(5, parsed.Count);
        Assert.True(parsed.Single(p => p.Name.StartsWith("E2A4F912", StringComparison.Ordinal)).IsProtectedSystem);
        Assert.True(parsed.Single(p => p.Name == "Microsoft.6365217CE6EB4").IsProtectedSystem);
        Assert.True(parsed.Single(p => p.Name == "Contoso.NonRemovableApp").IsProtectedSystem);
        Assert.True(parsed.Single(p => p.Name == "Contoso.SystemSigned").IsProtectedSystem);
        Assert.False(parsed.Single(p => p.Name == "Contoso.UserBloat").IsProtectedSystem);

        // Context menu protection for shell32.dll and System32 Microsoft extensions
        var shell32Entry = new ContextMenuExtensionEntry(
            "HKLM:test",
            "OpenWith",
            "{09799AFB-AD67-11D1-ABCD-00C04FC30936}",
            "HKLM",
            @"Software\Classes\*\shellex\ContextMenuHandlers\OpenWith",
            @"C:\Windows\system32\shell32.dll",
            IsEnabled: true,
            IsMicrosoft: true);

        Assert.True(BloatwareAndTasksManager.IsProtectedContextMenuExtension(shell32Entry, out var reason));
        Assert.Contains("shell32.dll", reason, StringComparison.OrdinalIgnoreCase);

        var backupDir = CreateTempDir("FoshepticCtxBackup");
        try
        {
            var manager = new BloatwareAndTasksManager(Path.Combine(backupDir, "backup.json"));
            var res = manager.SetContextMenuExtensionEnabled(shell32Entry, enable: false);
            Assert.False(res.Success);
            Assert.Contains("ProtectedSystem", res.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            SafeDeleteDir(backupDir);
        }
    }

    [Fact]
    public async Task DuplicateFinder_emits_3_stage_progress_and_separates_head_tail_collisions()
    {
        var ct = TestContext.Current.CancellationToken;
        var root = CreateTempDir("FoshepticDup3Stage");
        try
        {
            var payload = new byte[48 * 1024]; // 48KB (> 32KB head+tail window)
            new Random(99).NextBytes(payload);

            var dup1 = Path.Combine(root, "dup1.dat");
            var dup2 = Path.Combine(root, "dup2.dat");
            await File.WriteAllBytesAsync(dup1, payload, ct);
            await File.WriteAllBytesAsync(dup2, payload, ct);

            // Identical head 16KB and tail 16KB, different middle byte -> Stage 2 collides, Stage 3 separates
            var midDiff = (byte[])payload.Clone();
            midDiff[24 * 1024] ^= 0x55;
            var nearDup = Path.Combine(root, "middiff.dat");
            await File.WriteAllBytesAsync(nearDup, midDiff, ct);

            var stages = new List<string>();
            var progress = new InlineProgress<DuplicateScanProgress>(p =>
            {
                lock (stages)
                {
                    if (!stages.Contains(p.Stage))
                        stages.Add(p.Stage);
                }
            });

            var analyzer = new DiskAndDuplicateAnalyzer();
            var result = await analyzer.FindDuplicatesAsync(root, minFileSizeBytes: 1024, progress: progress, cancellationToken: ct);

            Assert.Single(result.Groups);
            Assert.Equal(2, result.Groups[0].Files.Count);
            Assert.DoesNotContain(result.Groups[0].Files, f => f.Path.Equals(nearDup, StringComparison.OrdinalIgnoreCase));
            Assert.Contains("Scanning", stages);
            Assert.Contains("PartialHash", stages);
            Assert.Contains("FullHash", stages);
        }
        finally
        {
            SafeDeleteDir(root);
        }
    }

    private sealed class InlineProgress<T>(Action<T> onReport) : IProgress<T>
    {
        public void Report(T value) => onReport(value);
    }
}
