using Fosheptic.Scanner.Analysis;
using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Tests;

public sealed class AntiCheatReadinessTests
{
    private sealed class FakeAntiCheatEnvironment : IAntiCheatEnvironment
    {
        public string BcdEnumOutput { get; set; } = string.Empty;
        public bool BcdEnumSuccess { get; set; } = true;
        public string BcdError { get; set; } = string.Empty;
        public List<string[]> ExecutedBcdCommands { get; } = [];
        public bool SecureBootEnabled { get; set; } = true;
        public bool Tpm20Ready { get; set; } = true;
        public bool VbsRunning { get; set; } = true;
        public bool HvciRunning { get; set; } = true;
        public bool KernelDmaEnabled { get; set; } = true;
        public List<RootCertificateAuditEntry> SuspiciousRoots { get; } = [];

        public (bool Success, string StdOut, string StdErr) RunBcdEdit(IReadOnlyList<string> args)
        {
            ExecutedBcdCommands.Add(args.ToArray());
            if (args.Count >= 2 && args[0] == "/enum")
                return (BcdEnumSuccess, BcdEnumOutput, BcdError);
            return (true, "The operation completed successfully.", string.Empty);
        }

        public (bool Exists, object? Value) ReadLocalMachineRegistry(string subKey, string valueName)
        {
            if (subKey.EndsWith(@"SecureBoot\State", StringComparison.OrdinalIgnoreCase) &&
                valueName == "UEFISecureBootEnabled")
            {
                return (true, SecureBootEnabled ? 1 : 0);
            }
            return (false, null);
        }

        public (bool Tpm20Ready, string Detail) QueryTpm20() =>
            (Tpm20Ready, Tpm20Ready ? "TPM 2.0 active." : "TPM 2.0 not detected.");

        public (bool VbsRunning, bool HvciRunning, bool KernelDmaEnabled, string VbsHvciDetail, string KernelDmaDetail) QueryDeviceGuardAndDma() =>
            (VbsRunning, HvciRunning, KernelDmaEnabled,
                HvciRunning ? "VBS & HVCI Running." : "HVCI disabled.",
                KernelDmaEnabled ? "Kernel DMA Protection active." : "Kernel DMA Protection disabled.");

        public (IReadOnlyList<RootCertificateAuditEntry> Suspicious, int TotalAudited) AuditRootCertificates() =>
            (SuspiciousRoots, 42 + SuspiciousRoots.Count);
    }

    [Fact]
    public void ParseBcdEditEnumOutput_detects_enabled_flags_and_clean_state()
    {
        const string dirtyOutput = """
            Windows Boot Loader
            -------------------
            identifier              {current}
            device                  partition=C:
            path                    \Windows\system32\winload.efi
            testsigning             Yes
            nointegritychecks       On
            debug                   Yes
            """;

        var dirty = AntiCheatReadinessAuditor.ParseBcdEditEnumOutput(dirtyOutput);
        Assert.True(dirty.ParsedSuccessfully);
        Assert.True(dirty.TestSigningEnabled);
        Assert.True(dirty.NoIntegrityChecksEnabled);
        Assert.True(dirty.DebugEnabled);

        const string cleanOutput = """
            Windows Boot Loader
            -------------------
            identifier              {current}
            device                  partition=C:
            path                    \Windows\system32\winload.efi
            testsigning             No
            """;

        var clean = AntiCheatReadinessAuditor.ParseBcdEditEnumOutput(cleanOutput);
        Assert.True(clean.ParsedSuccessfully);
        Assert.False(clean.TestSigningEnabled);
        Assert.False(clean.NoIntegrityChecksEnabled);
        Assert.False(clean.DebugEnabled);

        var empty = AntiCheatReadinessAuditor.ParseBcdEditEnumOutput("");
        Assert.False(empty.ParsedSuccessfully);
    }

    [Fact]
    public void RestoreSafeBootConfig_writes_json_backup_and_restores_flags()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"fsh-bcd-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var backupPath = Path.Combine(tempDir, "bcd-backup.json");

        try
        {
            var env = new FakeAntiCheatEnvironment
            {
                BcdEnumOutput = """
                    identifier              {current}
                    testsigning             Yes
                    nointegritychecks       No
                    debug                   Yes
                    """
            };

            var res = AntiCheatReadinessAuditor.RestoreSafeBootConfig(env, backupPath);
            Assert.True(res.Success);
            Assert.True(res.RebootRequired);
            Assert.True(File.Exists(backupPath));

            Assert.Contains(env.ExecutedBcdCommands, cmd => cmd.SequenceEqual(["/set", "{current}", "testsigning", "off"]));
            Assert.Contains(env.ExecutedBcdCommands, cmd => cmd.SequenceEqual(["/set", "{current}", "debug", "off"]));
            Assert.DoesNotContain(env.ExecutedBcdCommands, cmd => cmd.SequenceEqual(["/set", "{current}", "nointegritychecks", "off"]));

            env.ExecutedBcdCommands.Clear();
            var restoreRes = AntiCheatReadinessAuditor.RestoreBcdEditFromBackup(env, backupPath);
            Assert.True(restoreRes.Success);
            Assert.Contains(env.ExecutedBcdCommands, cmd => cmd.SequenceEqual(["/set", "{current}", "testsigning", "on"]));
            Assert.Contains(env.ExecutedBcdCommands, cmd => cmd.SequenceEqual(["/set", "{current}", "nointegritychecks", "off"]));
            Assert.Contains(env.ExecutedBcdCommands, cmd => cmd.SequenceEqual(["/set", "{current}", "debug", "on"]));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Readiness_checklist_scores_all_pass_at_100_and_penalizes_missing_requirements()
    {
        var readyEnv = new FakeAntiCheatEnvironment
        {
            BcdEnumOutput = "identifier {current}\ntestsigning No\nnointegritychecks No\ndebug No",
            SecureBootEnabled = true,
            Tpm20Ready = true,
            VbsRunning = true,
            HvciRunning = true,
            KernelDmaEnabled = true
        };

        var readyReport = AntiCheatReadinessAuditor.RunFullAudit(readyEnv);
        Assert.Equal(100, readyReport.OverallScore);
        Assert.Equal(4, readyReport.Checklists.Count);
        Assert.All(readyReport.Checklists, c =>
        {
            Assert.True(c.IsReady);
            Assert.Equal(100, c.Score);
        });

        var brokenEnv = new FakeAntiCheatEnvironment
        {
            BcdEnumOutput = "identifier {current}\ntestsigning Yes\nnointegritychecks No\ndebug No",
            SecureBootEnabled = false,
            Tpm20Ready = false,
            VbsRunning = false,
            HvciRunning = false,
            KernelDmaEnabled = false
        };
        brokenEnv.SuspiciousRoots.Add(new RootCertificateAuditEntry(
            "CurrentUser", "CN=TestRootSpoofer", "CN=TestRootSpoofer",
            "DEADBEEF", DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1),
            false, "Non-standard root"));

        var brokenReport = AntiCheatReadinessAuditor.RunFullAudit(brokenEnv);
        Assert.True(brokenReport.OverallScore < 60);
        Assert.All(brokenReport.Checklists, c => Assert.False(c.IsReady));

        var vanguard = brokenReport.Checklists.Single(c => c.TargetName == "Vanguard");
        Assert.Contains(vanguard.Checks, c => c.Id == "secure-boot" && c.Status == "Fail");
        Assert.Contains(vanguard.Checks, c => c.Id == "tpm-20" && c.Status == "Fail");
        Assert.Contains(vanguard.Checks, c => c.Id == "bcd-testsigning" && c.Status == "Fail");
        Assert.Contains(vanguard.Checks, c => c.Id == "root-certs" && c.Status == "Fail");
    }

    [Fact]
    public void Standard_root_certificate_check_distinguishes_trusted_cas_and_suspicious_roots()
    {
        Assert.True(AntiCheatReadinessAuditor.IsStandardRootCertificate(
            "CN=Microsoft Root Certificate Authority 2011, O=Microsoft Corporation, C=US",
            "CN=Microsoft Root Certificate Authority 2011, O=Microsoft Corporation, C=US"));
        Assert.True(AntiCheatReadinessAuditor.IsStandardRootCertificate(
            "CN=DigiCert Global Root G2, OU=www.digicert.com, O=DigiCert Inc, C=US",
            "CN=DigiCert Global Root G2, OU=www.digicert.com, O=DigiCert Inc, C=US"));

        Assert.False(AntiCheatReadinessAuditor.IsStandardRootCertificate(
            "CN=DO_NOT_TRUST_FiddlerRoot, O=DO_NOT_TRUST",
            "CN=DO_NOT_TRUST_FiddlerRoot, O=DO_NOT_TRUST"));
        Assert.False(AntiCheatReadinessAuditor.IsStandardRootCertificate(
            "CN=Unknown Custom Spoofer CA",
            "CN=Unknown Custom Spoofer CA"));
    }

    [Fact]
    public void Service_safety_guard_blocks_protected_and_microsoft_services_and_allows_unsigned_temp_driver()
    {
        Assert.False(CheatRemnantCleaner.CanSafelyRemoveService("vgk", @"C:\Program Files\Riot Vanguard\vgk.sys", false, null, out _));
        Assert.False(CheatRemnantCleaner.CanSafelyRemoveService("BEService", @"C:\Program Files (x86)\Common Files\BattlEye\BEService.exe", false, null, out _));
        Assert.False(CheatRemnantCleaner.CanSafelyRemoveService("EasyAntiCheat_EOS", @"C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.exe", false, null, out _));
        Assert.False(CheatRemnantCleaner.CanSafelyRemoveService("WdFilter", @"C:\Windows\System32\drivers\wd\WdFilter.sys", true, "Microsoft Windows", out _));
        Assert.False(CheatRemnantCleaner.CanSafelyRemoveService("customms", @"C:\ProgramData\ms.sys", true, "Microsoft Corporation", out _));

        Assert.True(CheatRemnantCleaner.CanSafelyRemoveService(
            "kdmapper_tmp_svc",
            @"C:\Users\Test\AppData\Local\Temp\kdmapper.sys",
            false,
            null,
            out _));
    }

    [Fact]
    public void Game_folder_scanner_detects_unsigned_proxy_dlls_and_quarantines_with_rollback()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"fsh-game-test-{Guid.NewGuid():N}");
        var gameDir = Path.Combine(tempRoot, "MyGame");
        var quarantineDir = Path.Combine(tempRoot, "Quarantine");
        var rollbackLog = Path.Combine(tempRoot, "rollback.json");
        Directory.CreateDirectory(gameDir);

        try
        {
            var proxyDll = Path.Combine(gameDir, "dinput8.dll");
            var dxgiDll = Path.Combine(gameDir, "dxgi.dll");
            var loaderFile = Path.Combine(gameDir, "kdmapper_loader.exe");
            var normalDll = Path.Combine(gameDir, "game_engine.dll");

            File.WriteAllBytes(proxyDll, [0x4D, 0x5A, 0x90, 0x00]);
            File.WriteAllBytes(dxgiDll, [0x4D, 0x5A, 0x90, 0x00]);
            File.WriteAllBytes(loaderFile, [0x4D, 0x5A, 0x90, 0x00]);
            File.WriteAllBytes(normalDll, [0x4D, 0x5A, 0x90, 0x00]);

            var findings = CheatRemnantCleaner.ScanGameFoldersForRemnants([("Steam", gameDir)]);
            Assert.Equal(3, findings.Count);
            Assert.Contains(findings, f => f.FileName == "dinput8.dll" && f.Kind == "unsigned-proxy-dll");
            Assert.Contains(findings, f => f.FileName == "dxgi.dll" && f.Kind == "unsigned-proxy-dll");
            Assert.Contains(findings, f => f.FileName == "kdmapper_loader.exe" && f.Kind == "loader-remnant");
            Assert.DoesNotContain(findings, f => f.FileName == "game_engine.dll");

            var qRes = CheatRemnantCleaner.RemoveGameRemnant(
                proxyDll,
                RemnantRemovalMode.Quarantine,
                "Test unsigned proxy DLL",
                quarantineDir,
                rollbackLog);

            Assert.True(qRes.Success);
            Assert.NotNull(qRes.RollbackId);
            Assert.False(File.Exists(proxyDll));
            Assert.True(File.Exists(qRes.QuarantinePath));

            var restoreRes = CheatRemnantCleaner.RestoreQuarantinedRemnant(qRes.RollbackId!, rollbackLog);
            Assert.True(restoreRes.Success);
            Assert.True(File.Exists(proxyDll));
            Assert.False(File.Exists(qRes.QuarantinePath));
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void Game_file_safety_guard_blocks_windows_system_paths()
    {
        var sysDll = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "kernel32.dll");
        Assert.False(CheatRemnantCleaner.CanSafelyRemoveGameFile(sysDll, out _));
        Assert.False(CheatRemnantCleaner.CanSafelyRemoveGameFile(@"C:\", out _));
        Assert.False(CheatRemnantCleaner.CanSafelyRemoveGameFile("", out _));
    }
}
