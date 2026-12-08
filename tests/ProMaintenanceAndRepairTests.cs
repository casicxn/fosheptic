using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Tests;

public sealed class ProMaintenanceAndRepairTests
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
            // Best-effort cleanup.
        }
    }

    [Fact]
    public async Task UpdateRemnants_scanner_and_cleaner_measures_and_cleans_temp_remnant_dirs_safely()
    {
        var ct = TestContext.Current.CancellationToken;
        var root = CreateTempDir("FoshepticRemnantTest");
        try
        {
            var winDir = Path.Combine(root, "Windows");
            var wuDownload = Directory.CreateDirectory(Path.Combine(winDir, "SoftwareDistribution", "Download")).FullName;
            var cbsLogs = Directory.CreateDirectory(Path.Combine(winDir, "Logs", "CBS")).FullName;
            var winOld = Directory.CreateDirectory(Path.Combine(root, "Windows.old")).FullName;

            await File.WriteAllBytesAsync(Path.Combine(wuDownload, "pkg1.cab"), new byte[4096], ct);
            await File.WriteAllBytesAsync(Path.Combine(cbsLogs, "cbs.log"), new byte[2048], ct);
            await File.WriteAllBytesAsync(Path.Combine(winOld, "old.dat"), new byte[1024], ct);

            var service = new WindowsUpdateAndHealthRepairService(
                systemDriveRootOverride: root,
                windowsDirOverride: winDir);

            var targets = await service.ScanUpdateRemnantsAsync(ct);
            Assert.Equal(3, targets.Count);
            Assert.Contains(targets, t => t.Id == "wu-download" && t.SizeBytes == 4096 && t.FileCount == 1);
            Assert.Contains(targets, t => t.Id == "win-cbs-logs" && t.SizeBytes == 2048 && t.FileCount == 1);
            Assert.Contains(targets, t => t.Id == "win-old" && t.SizeBytes == 1024 && t.FileCount == 1);

            var unsafeTarget = new UpdateRemnantTarget("bad", "Bad", Path.Combine(root, "Users", "Docs"), 100, 1, true);
            var cleanTargets = targets.Where(t => t.Id is "wu-download" or "win-old").Append(unsafeTarget);

            var cleanRes = await service.CleanUpdateRemnantsAsync(cleanTargets, ct);
            Assert.Equal(2, cleanRes.DeletedFiles);
            Assert.Equal(5120, cleanRes.FreedBytes);
            Assert.Single(cleanRes.Errors);
            Assert.False(Directory.Exists(winOld));
            Assert.True(Directory.Exists(wuDownload));
            Assert.Empty(Directory.EnumerateFiles(wuDownload));
            Assert.True(File.Exists(Path.Combine(cbsLogs, "cbs.log")));
        }
        finally
        {
            SafeDeleteDir(root);
        }
    }

    [Fact]
    public void RevoLeftoverScan_enforces_strict_blocklist_and_cleans_matching_leftovers()
    {
        var root = CreateTempDir("FoshepticLeftoverTest");
        try
        {
            var roaming = Directory.CreateDirectory(Path.Combine(root, "Roaming")).FullName;
            var local = Directory.CreateDirectory(Path.Combine(root, "Local")).FullName;
            var programData = Directory.CreateDirectory(Path.Combine(root, "ProgramData")).FullName;

            // Protected directories that must NEVER be returned even if appName matches
            var blockedNames = new[] { "Windows", "Microsoft", "Fosheptic", "System32", "Program Files", "Packages", "Temp" };
            foreach (var b in blockedNames)
            {
                Directory.CreateDirectory(Path.Combine(local, b));
                Assert.False(AppUninstallerAndLeftoverService.IsSafeLeftoverCandidate(b, Path.Combine(local, b)));
            }

            // Matching app leftover
            var appLeftover = Directory.CreateDirectory(Path.Combine(roaming, "AcmeWidgetPro")).FullName;
            File.WriteAllBytes(Path.Combine(appLeftover, "cache.dat"), new byte[1536]);

            var recycled = new List<string>();
            var svc = new AppUninstallerAndLeftoverService(
                roamingAppDataOverride: roaming,
                localAppDataOverride: local,
                programDataOverride: programData,
                recycleMoverOverride: p =>
                {
                    recycled.Add(p);
                    return new FindingCleanResult(true, "Moved", p);
                });

            // Blocklisted name query must yield empty
            Assert.Empty(svc.ScanProgramLeftovers("Microsoft"));
            Assert.Empty(svc.ScanProgramLeftovers("Fosheptic"));

            // Matching app query yields AcmeWidgetPro
            var leftovers = svc.ScanProgramLeftovers("AcmeWidgetPro 2.1");
            Assert.Single(leftovers);
            Assert.Equal(appLeftover, leftovers[0].Path);
            Assert.Equal(1536, leftovers[0].SizeBytes);

            var cleanRes = svc.CleanLeftoversToRecycleBin([appLeftover, Path.Combine(local, "Microsoft")]);
            Assert.Equal(1, cleanRes.MovedCount);
            Assert.Equal(1, cleanRes.FailedCount);
            Assert.Single(recycled);
            Assert.Equal(appLeftover, recycled[0]);
        }
        finally
        {
            SafeDeleteDir(root);
        }
    }

    [Fact]
    public void RestartManager_detects_live_file_lock_on_temp_file_and_protects_os_processes()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var root = CreateTempDir("FoshepticLockTest");
        try
        {
            var lockedFile = Path.Combine(root, "locked.tmp");
            var svc = new FileUnlockerAndWingetService();

            using (var fs = new FileStream(lockedFile, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                fs.WriteByte(0x42);
                fs.Flush();

                var lockers = svc.FindLockingProcesses(lockedFile);
                Assert.Contains(lockers, p => p.Pid == Environment.ProcessId);
            }

            // Protected OS process check
            Assert.True(FileUnlockerAndWingetService.IsProtectedSystemProcessName("svchost.exe"));
            Assert.True(FileUnlockerAndWingetService.IsProtectedSystemProcessName("explorer"));
            Assert.False(FileUnlockerAndWingetService.IsProtectedSystemProcessName("notepad.exe"));

            var blockedKill = svc.TerminateLockingProcess(4);
            Assert.False(blockedKill.Success);
            Assert.Contains("ProtectedSystem", blockedKill.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            SafeDeleteDir(root);
        }
    }

    [Fact]
    public void ParseWingetUpgradeOutput_parses_standard_table_cleanly()
    {
        const string sample = """
            Name                               Id                              Version         Available       Source
            -------------------------------------------------------------------------------------------------------
            Git                                Git.Git                         2.45.2          2.47.1          winget
            Mozilla Firefox (x64 en-US)        Mozilla.Firefox                 130.0           132.0.1         winget
            Microsoft Visual Studio Code       Microsoft.VisualStudioCode      1.92.0          1.95.3          winget
            3 upgrades available.
            """;

        var entries = FileUnlockerAndWingetService.ParseWingetUpgradeOutput(sample);

        Assert.Equal(3, entries.Count);
        Assert.Equal("Git", entries[0].Name);
        Assert.Equal("Git.Git", entries[0].Id);
        Assert.Equal("2.45.2", entries[0].CurrentVersion);
        Assert.Equal("2.47.1", entries[0].AvailableVersion);
        Assert.Equal("winget", entries[0].Source);

        Assert.Equal("Mozilla.Firefox", entries[1].Id);
        Assert.Equal("132.0.1", entries[1].AvailableVersion);

        Assert.Equal("Microsoft Visual Studio Code", entries[2].Name);
        Assert.Equal("Microsoft.VisualStudioCode", entries[2].Id);
    }
}
