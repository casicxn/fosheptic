using System.Text.Json;
using Fosheptic.Scanner;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Scanner.Storage;
using Fosheptic.Scanner.SystemTools;
using Fosheptic.Wire;

namespace Fosheptic.Tests;

public sealed class SystemSuiteFeaturesTests
{
    private static string CreateTempDir(string prefix)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static ScanReport BuildReport(DateTimeOffset when, params Evidence[] evidence) =>
        new(2, Scope.Version, when.AddSeconds(-2), when, evidence)
        {
            Findings = [],
            Collectors = Scope.ExtendedCollectors.Select(cid =>
                new CollectorResult(
                    cid,
                    evidence.Any(e => e.Source == cid) ? "collected" : "absent",
                    evidence.Count(e => e.Source == cid),
                    null)).ToArray()
        };

    private static StoredScanRecord BuildStoredRecord(
        string id,
        DateTimeOffset when,
        int riskScore,
        string verdict,
        string machineName,
        params Evidence[] evidence)
    {
        var report = BuildReport(when, evidence);
        var analysis = EvidenceAnalysis.Create(report);
        return new StoredScanRecord(
            id,
            when,
            1000.0,
            machineName,
            verdict,
            verdict == "review_required" ? "HIGH" : "CLEAN",
            analysis.Summary,
            evidence.Length,
            analysis.Indicators.Length,
            analysis.AssessedSources,
            analysis.TotalSources,
            report,
            analysis)
        {
            RiskScore = riskScore
        };
    }

    // =========================================================================
    // Feature #4: NVMe/SATA S.M.A.R.T. Disk Health
    // =========================================================================

    [Fact]
    public void SmartDiskMonitor_maps_media_bus_health_and_warnings_accurately()
    {
        Assert.Equal("HDD", SmartDiskMonitor.MapMediaType(3));
        Assert.Equal("SSD", SmartDiskMonitor.MapMediaType(4));
        Assert.Equal("SCM", SmartDiskMonitor.MapMediaType(5));
        Assert.Equal("Unspecified", SmartDiskMonitor.MapMediaType(0));

        Assert.Equal("NVMe", SmartDiskMonitor.MapBusType(17));
        Assert.Equal("SATA", SmartDiskMonitor.MapBusType(11));
        Assert.Equal("USB", SmartDiskMonitor.MapBusType(7));
        Assert.Equal("Unknown", SmartDiskMonitor.MapBusType(null));

        Assert.Equal("Healthy", SmartDiskMonitor.MapHealthStatus(0));
        Assert.Equal("Warning", SmartDiskMonitor.MapHealthStatus(1));
        Assert.Equal("Unhealthy", SmartDiskMonitor.MapHealthStatus(2));

        var nonAdminSummary = SmartDiskMonitor.BuildWarningSummary("Healthy", null, null, null, null, reliabilityAvailable: false);
        Assert.Contains("Healthy", nonAdminSummary, StringComparison.OrdinalIgnoreCase);

        var healthySummary = SmartDiskMonitor.BuildWarningSummary("Healthy", 38.0, 4, 0, 0, reliabilityAvailable: true);
        Assert.Contains("No S.M.A.R.T. warnings", healthySummary, StringComparison.Ordinal);

        var warnSummary = SmartDiskMonitor.BuildWarningSummary("Warning", 76.5, 92, 3, 1, reliabilityAvailable: true);
        Assert.Contains("Warning", warnSummary, StringComparison.Ordinal);
        Assert.Contains("Critical temperature", warnSummary, StringComparison.Ordinal);
        Assert.Contains("Critical flash wear", warnSummary, StringComparison.Ordinal);
        Assert.Contains("Read errors: 3", warnSummary, StringComparison.Ordinal);
        Assert.Contains("Write errors: 1", warnSummary, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SmartDiskMonitor_and_SystemHealthMonitor_query_live_disks_safely()
    {
        if (!OperatingSystem.IsWindows()) return;

        var smartDisks = SmartDiskMonitor.QueryDisks();
        Assert.NotNull(smartDisks);
        Assert.All(smartDisks, d =>
        {
            Assert.False(string.IsNullOrWhiteSpace(d.Model));
            Assert.False(string.IsNullOrWhiteSpace(d.MediaType));
            Assert.False(string.IsNullOrWhiteSpace(d.BusType));
            Assert.False(string.IsNullOrWhiteSpace(d.HealthStatus));
            Assert.False(string.IsNullOrWhiteSpace(d.WarningSummary));
        });

        var health = await SystemHealthMonitor.CaptureAsync(TestContext.Current.CancellationToken);
        Assert.NotNull(health.SmartDisks);
        Assert.Equal(smartDisks.Count, health.SmartDisks.Count);
    }

    // =========================================================================
    // Feature #7: Orphaned App & Uninstall Leftover Scanner
    // =========================================================================

    [Fact]
    public void OrphanedAppScanner_protects_system_and_vendor_dirs_and_finds_only_unmatched_orphans()
    {
        var tempRoot = CreateTempDir("FoshepticOrphanTest");
        try
        {
            var localMock = Path.Combine(tempRoot, "LocalAppData");
            Directory.CreateDirectory(localMock);

            var orphanDir = Path.Combine(localMock, "OldRemovedUtility");
            var installedDir = Path.Combine(localMock, "InstalledAppSuite");
            var microsoftDir = Path.Combine(localMock, "Microsoft");
            var foshepticDir = Path.Combine(localMock, "Fosheptic");
            var steamDir = Path.Combine(localMock, "Steam");
            var nvidiaDir = Path.Combine(localMock, "NVIDIA");

            Directory.CreateDirectory(orphanDir);
            Directory.CreateDirectory(installedDir);
            Directory.CreateDirectory(microsoftDir);
            Directory.CreateDirectory(foshepticDir);
            Directory.CreateDirectory(steamDir);
            Directory.CreateDirectory(nvidiaDir);

            File.WriteAllBytes(Path.Combine(orphanDir, "leftover.dat"), new byte[1536]);
            File.WriteAllBytes(Path.Combine(installedDir, "active.dat"), new byte[512]);
            File.WriteAllBytes(Path.Combine(microsoftDir, "sys.dat"), new byte[256]);
            File.WriteAllBytes(Path.Combine(foshepticDir, "settings.json"), new byte[64]);

            var scanner = new OrphanedAppScanner(
                rootsOverride: [("LocalAppData", localMock)],
                installedTokensOverride: ["InstalledAppSuite"]);

            var orphans = scanner.ScanOrphans();
            Assert.Single(orphans);
            Assert.Equal(orphanDir, orphans[0].Path);
            Assert.Equal(1536, orphans[0].SizeBytes);
            Assert.Contains("Uninstall", orphans[0].Reason, StringComparison.OrdinalIgnoreCase);

            // Protected & out-of-scope paths must always be blocked by SafeDeleteOrphan
            Assert.False(scanner.SafeDeleteOrphan(microsoftDir).Success);
            Assert.False(scanner.SafeDeleteOrphan(foshepticDir).Success);
            Assert.False(scanner.SafeDeleteOrphan(steamDir).Success);
            Assert.False(scanner.SafeDeleteOrphan(nvidiaDir).Success);
            Assert.False(scanner.SafeDeleteOrphan(@"C:\Windows\System32").Success);
            Assert.False(scanner.SafeDeleteOrphan(tempRoot).Success);
            Assert.True(Directory.Exists(microsoftDir));
            Assert.True(Directory.Exists(foshepticDir));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // Feature #8: App-Aware Previewable Cache Cleaner
    // =========================================================================

    [Fact]
    public void AppCacheCleaner_previews_and_cleans_only_caches_preserving_cookies_history_and_locked_files()
    {
        var tempRoot = CreateTempDir("FoshepticAppCacheTest");
        FileStream? lockStream = null;
        try
        {
            var localApp = Path.Combine(tempRoot, "LocalAppData");
            var roamingApp = Path.Combine(tempRoot, "RoamingAppData");
            var programData = Path.Combine(tempRoot, "ProgramData");
            var winDir = Path.Combine(tempRoot, "Windows");

            // Chrome profile with cache + sensitive user data
            var chromeDefault = Path.Combine(localApp, "Google", "Chrome", "User Data", "Default");
            var chromeCache = Path.Combine(chromeDefault, "Cache");
            var chromeCodeCache = Path.Combine(chromeDefault, "Code Cache");
            var chromeGpuCache = Path.Combine(chromeDefault, "GPUCache");
            Directory.CreateDirectory(chromeCache);
            Directory.CreateDirectory(chromeCodeCache);
            Directory.CreateDirectory(chromeGpuCache);

            var cookiesFile = Path.Combine(chromeDefault, "Cookies");
            var historyFile = Path.Combine(chromeDefault, "History");
            var bookmarksFile = Path.Combine(chromeDefault, "Bookmarks");
            var loginDataFile = Path.Combine(chromeDefault, "Login Data");
            File.WriteAllText(cookiesFile, "session=keep");
            File.WriteAllText(historyFile, "history=keep");
            File.WriteAllText(bookmarksFile, "bookmarks=keep");
            File.WriteAllText(loginDataFile, "passwords=keep");

            File.WriteAllBytes(Path.Combine(chromeCache, "f_0001"), new byte[1024]);
            var lockedCacheFile = Path.Combine(chromeCache, "data_locked");
            File.WriteAllBytes(lockedCacheFile, new byte[512]);
            File.WriteAllBytes(Path.Combine(chromeCodeCache, "wasm.bin"), new byte[256]);
            File.WriteAllBytes(Path.Combine(chromeGpuCache, "shader.bin"), new byte[128]);

            // Firefox cache2 + places.sqlite
            var ffProfile = Path.Combine(localApp, "Mozilla", "Firefox", "Profiles", "default-release");
            var ffCache2 = Path.Combine(ffProfile, "cache2");
            Directory.CreateDirectory(ffCache2);
            var ffPlaces = Path.Combine(ffProfile, "places.sqlite");
            File.WriteAllText(ffPlaces, "keep-firefox-bookmarks");
            File.WriteAllBytes(Path.Combine(ffCache2, "entry1"), new byte[700]);

            // Discord, VS Code, npm, NuGet, pip, Delivery Optimization
            var discordCache = Path.Combine(roamingApp, "discord", "Cache");
            var vscodeCached = Path.Combine(roamingApp, "Code", "CachedData");
            var npmCache = Path.Combine(localApp, "npm-cache");
            var nugetHttp = Path.Combine(localApp, "NuGet", "http-cache");
            var pipCache = Path.Combine(localApp, "pip", "cache");
            var doCache = Path.Combine(programData, "Microsoft", "Windows", "DeliveryOptimization", "Cache");

            foreach (var dir in new[] { discordCache, vscodeCached, npmCache, nugetHttp, pipCache, doCache })
            {
                Directory.CreateDirectory(dir);
                File.WriteAllBytes(Path.Combine(dir, "item.cache"), new byte[200]);
            }

            Assert.False(AppCacheCleaner.IsSafeAppCachePath(cookiesFile));
            Assert.False(AppCacheCleaner.IsSafeAppCachePath(historyFile));
            Assert.False(AppCacheCleaner.IsSafeAppCachePath(bookmarksFile));
            Assert.False(AppCacheCleaner.IsSafeAppCachePath(chromeDefault));
            Assert.True(AppCacheCleaner.IsSafeAppCachePath(chromeCache));
            Assert.True(AppCacheCleaner.IsSafeAppCachePath(ffCache2));

            var cleaner = new AppCacheCleaner(localApp, roamingApp, programData, winDir);
            var preview = cleaner.PreviewCaches();

            Assert.Contains(preview, t => t.Id == "chrome-default-cache" && t.FileCount == 2 && t.SizeBytes == 1536);
            Assert.Contains(preview, t => t.Id == "firefox-default-release-cache2" && t.SizeBytes == 700);
            Assert.Contains(preview, t => t.Id == "discord-cache");
            Assert.Contains(preview, t => t.Id == "vscode-cached-data");
            Assert.Contains(preview, t => t.Id == "npm-cache-local");
            Assert.Contains(preview, t => t.Id == "nuget-http-cache");
            Assert.Contains(preview, t => t.Id == "pip-cache");
            Assert.Contains(preview, t => t.Id == "win-delivery-opt-pd");

            // Lock one file and clean only chrome-default-cache + pip-cache
            lockStream = new FileStream(lockedCacheFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            var cleanResult = cleaner.CleanTargets(["chrome-default-cache", "pip-cache"]);

            Assert.Equal(1224, cleanResult.FreedBytes);
            Assert.Equal(2, cleanResult.DeletedFiles);
            Assert.Equal(1, cleanResult.SkippedLockedFiles);
            Assert.Equal(2, cleanResult.CleanedTargetIds.Count);

            // Unselected caches & all sensitive browser profile files must remain untouched
            Assert.True(File.Exists(cookiesFile));
            Assert.True(File.Exists(historyFile));
            Assert.True(File.Exists(bookmarksFile));
            Assert.True(File.Exists(loginDataFile));
            Assert.True(File.Exists(ffPlaces));
            Assert.True(File.Exists(Path.Combine(ffCache2, "entry1")));
            Assert.True(File.Exists(Path.Combine(discordCache, "item.cache")));
        }
        finally
        {
            lockStream?.Dispose();
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // Feature #9: Reversible Privacy, Service & HOSTS Manager
    // =========================================================================

    [Fact]
    public void PrivacyAndHostsManager_toggles_privacy_with_backup_restore_and_manages_hosts_with_backup()
    {
        var tempRoot = CreateTempDir("FoshepticPrivacyHostsTest");
        try
        {
            var backupPath = Path.Combine(tempRoot, "backups", "perf-backup.json");
            var hostsBackupDir = Path.Combine(tempRoot, "backups");
            var hostsPath = Path.Combine(tempRoot, "etc", "hosts");
            Directory.CreateDirectory(Path.GetDirectoryName(hostsPath)!);

            const string initialHosts = """
                # Initial system hosts
                127.0.0.1 localhost # local loopback
                # 0.0.0.0 paused.example # commented rule
                """;
            File.WriteAllText(hostsPath, initialHosts);

            var fakeReg = new InMemoryPrivacyRegistryStore();
            // Telemetry absent initially, AdvertisingId = 1, DiagTrack Start = 2
            fakeReg.Seed(localMachine: false, PrivacyAndHostsManager.AdvertisingSubKey, PrivacyAndHostsManager.AdvertisingValue, 1);
            fakeReg.Seed(localMachine: true, PrivacyAndHostsManager.DiagTrackSubKey, PrivacyAndHostsManager.DiagTrackStartValue, 2);

            var opt = new PerformanceOptimizer(backupPath: backupPath, cacheTargetsOverride: []);
            var mgr = new PrivacyAndHostsManager(opt, fakeReg, hostsPath, hostsBackupDir);

            var telRes = mgr.DisableWindowsTelemetry(true);
            var adRes = mgr.DisableAdvertisingId(true);
            var diagRes = mgr.DisableDiagTrackService(true);

            Assert.True(telRes.Success);
            Assert.True(adRes.Success);
            Assert.True(diagRes.Success);

            var afterDisable = mgr.GetPrivacyStatus();
            Assert.True(afterDisable.TelemetryDisabled);
            Assert.True(afterDisable.AdvertisingIdDisabled);
            Assert.True(afterDisable.DiagTrackDisabled);
            Assert.True(afterDisable.HasBackup);
            Assert.True(File.Exists(backupPath));

            // 1-Click restore reverts exact original state (including deleting AllowTelemetry because it didn't exist originally)
            var restoreRes = mgr.RestorePrivacyDefaults();
            Assert.True(restoreRes.Success);

            var afterRestore = mgr.GetPrivacyStatus();
            Assert.Null(afterRestore.TelemetryDisabled);
            Assert.False(afterRestore.AdvertisingIdDisabled);
            Assert.False(afterRestore.DiagTrackDisabled);

            // HOSTS viewer & safe backup-before-save
            var entries = mgr.ReadHostsEntries();
            Assert.Equal(2, entries.Count);
            Assert.True(entries[0].IsEnabled);
            Assert.Equal("127.0.0.1", entries[0].IpAddress);
            Assert.Equal("localhost", entries[0].Hostname);
            Assert.False(entries[1].IsEnabled);
            Assert.Equal("paused.example", entries[1].Hostname);

            // Invalid IP is rejected before modifying hosts
            var badSave = mgr.SaveHostsWithBackup([new HostsEntry(1, "not-an-ip", "bad.local", null, true, "")]);
            Assert.False(badSave.Success);
            Assert.Equal(initialHosts, File.ReadAllText(hostsPath));

            // Valid save writes hosts-*.bak with exact original content first
            entries.Add(new HostsEntry(3, "0.0.0.0", "telemetry.example", "blocked locally", true, ""));
            var saveRes = mgr.SaveHostsWithBackup(entries);
            Assert.True(saveRes.Success);
            Assert.NotNull(saveRes.BackupPath);
            Assert.True(File.Exists(saveRes.BackupPath!));
            Assert.StartsWith("hosts-", Path.GetFileName(saveRes.BackupPath!), StringComparison.OrdinalIgnoreCase);
            Assert.Equal(initialHosts, File.ReadAllText(saveRes.BackupPath!));

            var reloadedEntries = mgr.ReadHostsEntries();
            Assert.Equal(3, reloadedEntries.Count);
            Assert.Contains(reloadedEntries, e => e.Hostname == "telemetry.example" && e.IpAddress == "0.0.0.0" && e.IsEnabled);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // Feature #10: Golden Baseline & Persistence Watch
    // =========================================================================

    [Fact]
    public void BaselineManager_persists_baseline_and_detects_added_removed_changed_and_suspicious_items()
    {
        var tempRoot = CreateTempDir("FoshepticBaselineTest");
        try
        {
            var baselinePath = Path.Combine(tempRoot, "baseline.json");
            var manager = new BaselineManager(baselinePath);
            Assert.False(manager.Exists());

            var t1 = DateTimeOffset.UtcNow.AddHours(-2);
            var t2 = DateTimeOffset.UtcNow;

            var unchanged = new Evidence("windows-processes", "collected", "process")
            {
                Name = "notepad.exe",
                FullPath = @"C:\Windows\System32\notepad.exe",
                Signature = "trusted-offline",
                Sha256 = new string('a', 64)
            };
            var modifiedBefore = new Evidence("user-files", "collected", "executable")
            {
                Name = "helper.exe",
                FullPath = @"C:\Tools\helper.exe",
                Signature = "trusted-offline",
                Sha256 = new string('b', 64),
                SizeBytes = 1000
            };
            var removed = new Evidence("windows-autoruns", "collected", "autorun-entry")
            {
                Name = "OldUpdater",
                FullPath = @"C:\Tools\old.exe"
            };

            var baselineReport = BuildReport(t1, unchanged, modifiedBefore, removed);
            manager.SaveBaseline(baselineReport);
            Assert.True(manager.Exists());

            var loaded = manager.LoadBaseline();
            Assert.NotNull(loaded);
            Assert.Equal(3, loaded!.Evidence.Length);

            var modifiedAfter = modifiedBefore with
            {
                Signature = "digest-mismatch",
                Sha256 = new string('c', 64),
                SizeBytes = 2048
            };
            var addedDriver = new Evidence("kernel-drivers", "collected", "byovd-driver")
            {
                Name = "rtcore64.sys",
                FullPath = @"C:\Tools\rtcore64.sys",
                Signature = "unsigned"
            };
            var addedAutorun = new Evidence("windows-autoruns", "collected", "autorun-entry")
            {
                Name = "NewStartupTool",
                FullPath = @"C:\Tools\startup.exe",
                Signature = "unsigned"
            };

            var currentReport = BuildReport(t2, unchanged, modifiedAfter, addedDriver, addedAutorun);
            var diff = manager.CompareWithSavedBaseline(currentReport);
            Assert.NotNull(diff);
            Assert.Equal(2, diff!.AddedItems.Count);
            Assert.Single(diff.RemovedItems);
            Assert.Equal("OldUpdater", diff.RemovedItems[0].Name);
            Assert.Single(diff.ChangedItems);
            Assert.Contains(nameof(Evidence.Sha256), diff.ChangedItems[0].ChangedFields);
            Assert.Contains(nameof(Evidence.Signature), diff.ChangedItems[0].ChangedFields);
            Assert.True(diff.NewSuspiciousCount >= 1);
            Assert.Equal(2, diff.NewStartupOrDriverCount);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // Feature #11: Local Custom Allowlist & Rule-Based Triage
    // =========================================================================

    [Fact]
    public void LocalAllowlistStore_persists_rules_and_matches_hashes_signers_and_prefix_boundaries()
    {
        var tempRoot = CreateTempDir("FoshepticAllowlistTest");
        try
        {
            var allowlistPath = Path.Combine(tempRoot, "allowlist.json");
            var store = new LocalAllowlistStore(allowlistPath);
            Assert.Empty(store.LoadRules());

            var validHash = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
            var hashRule = store.AddRule(AllowlistRuleKind.Sha256, validHash, "Verified internal utility");
            var signerRule = store.AddRule(AllowlistRuleKind.Signer, "Contoso Labs Inc.", "Trusted publisher");
            var thumbRule = store.AddRule(AllowlistRuleKind.Signer, "AA BB CC DD EE FF 00 11 22 33 44 55 66 77 88 99 AA BB CC DD");
            var pathRule = store.AddRule(AllowlistRuleKind.PathPrefix, @"C:/Tools/TrustedSuite/");

            // Deduplication check
            var duplicate = store.AddRule(AllowlistRuleKind.Sha256, validHash.ToLowerInvariant());
            Assert.Equal(hashRule.Id, duplicate.Id);
            Assert.Equal(4, store.LoadRules().Count);

            // Overly broad drive root must be rejected
            Assert.Throws<ArgumentException>(() => store.AddRule(AllowlistRuleKind.PathPrefix, @"C:\"));

            // Reload from disk and verify matches
            var reloaded = new LocalAllowlistStore(allowlistPath);
            Assert.True(reloaded.IsAllowed(validHash.ToLowerInvariant(), null, null));
            Assert.True(reloaded.IsAllowed(null, "contoso labs inc.", null));
            Assert.True(reloaded.IsAllowed(null, "aabbccddeeff00112233445566778899aabbccdd", null));
            Assert.True(reloaded.IsAllowed(null, null, @"C:\Tools\TrustedSuite\bin\tool.exe"));
            Assert.True(reloaded.IsAllowed(null, null, @"C:\Tools\TrustedSuite"));

            // Sibling prefix must NOT match (boundary check!)
            Assert.False(reloaded.IsAllowed(null, null, @"C:\Tools\TrustedSuiteEvil\tool.exe"));
            Assert.False(reloaded.IsAllowed(new string('0', 64), "Unknown Signer", @"C:\Temp\random.exe"));

            // Remove rule
            Assert.True(reloaded.RemoveRule(signerRule.Id));
            Assert.True(reloaded.RemoveRule(thumbRule.Id));
            Assert.True(reloaded.RemoveRule(pathRule.Id));
            Assert.False(reloaded.IsAllowed(null, "Contoso Labs Inc.", @"C:\Tools\TrustedSuite\bin\tool.exe"));
            Assert.Single(reloaded.LoadRules());
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // Feature #12: Headless CLI Mode & PII-Redacted Support Bundle
    // =========================================================================

    [Fact]
    public void PiiRedactor_and_ReportExporter_redact_pii_while_preserving_valid_json()
    {
        var tempRoot = CreateTempDir("FoshepticRedactTest");
        try
        {
            const string sampleUser = "AliceDev";
            const string sampleHost = "WORKSTATION-99";

            var rawText = $@"User {sampleUser} on {sampleHost} ran C:\Users\{sampleUser}\AppData\Local\tool.exe from 192.168.1.42 / 10.24.8.15 / 172.16.5.88 (MAC AA:BB:CC:11:22:33 and 00-11-22-33-44-55).";
            var redacted = PiiRedactor.Redact(rawText, sampleUser, sampleHost);

            Assert.DoesNotContain(sampleUser, redacted, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(sampleHost, redacted, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("192.168.1.42", redacted, StringComparison.Ordinal);
            Assert.DoesNotContain("10.24.8.15", redacted, StringComparison.Ordinal);
            Assert.DoesNotContain("172.16.5.88", redacted, StringComparison.Ordinal);
            Assert.DoesNotContain("AA:BB:CC:11:22:33", redacted, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("00-11-22-33-44-55", redacted, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(@"C:\Users\<REDACTED>", redacted, StringComparison.Ordinal);
            Assert.Contains("<REDACTED_IP>", redacted, StringComparison.Ordinal);
            Assert.Contains("<REDACTED_MAC>", redacted, StringComparison.Ordinal);

            var ev = new Evidence("user-files", "collected", "executable")
            {
                Name = "helper.exe",
                FullPath = $@"C:\Users\{sampleUser}\Downloads\helper.exe",
                RelatedName = $"Host {sampleHost} ip 192.168.50.10 mac 12:34:56:78:9A:BC",
                Signature = "unsigned"
            };
            var record = BuildStoredRecord("scan-pii-1", DateTimeOffset.UtcNow, 15, "clean", sampleHost, ev);

            var outPath = Path.Combine(tempRoot, "support-bundle.json");
            ReportExporter.ExportRedactedJson(record, outPath, sampleUser, sampleHost);
            Assert.True(File.Exists(outPath));

            var exportedJson = File.ReadAllText(outPath);
            Assert.DoesNotContain(sampleUser, exportedJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(sampleHost, exportedJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("192.168.50.10", exportedJson, StringComparison.Ordinal);
            Assert.DoesNotContain("12:34:56:78:9A:BC", exportedJson, StringComparison.OrdinalIgnoreCase);

            // Must parse cleanly as valid JSON
            using var doc = JsonDocument.Parse(exportedJson);
            Assert.Equal(JsonValueKind.Object, doc.RootElement.ValueKind);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task Entry_headless_cli_handles_help_scan_export_redact_diff_and_error_exit_codes()
    {
        var tempRoot = CreateTempDir("FoshepticCliTest");
        try
        {
            var store = new LocalScanStore(Path.Combine(tempRoot, "scans"));
            var baselineMgr = new BaselineManager(Path.Combine(tempRoot, "baseline.json"));
            var ct = TestContext.Current.CancellationToken;

            // 1. --help returns 0
            var helpOut = new StringWriter();
            var helpErr = new StringWriter();
            var helpCode = await Entry.RunCliAsync(["--help"], helpOut, helpErr, store: store, baselineManager: baselineMgr, token: ct);
            Assert.Equal(0, helpCode);
            Assert.Contains("--scan", helpOut.ToString(), StringComparison.Ordinal);
            Assert.Equal(string.Empty, helpErr.ToString());

            // 2. Invalid / missing arguments return 3
            var errOut = new StringWriter();
            var errErr = new StringWriter();
            Assert.Equal(3, await Entry.RunCliAsync(["--export-json"], errOut, errErr, store: store, baselineManager: baselineMgr, token: ct));
            Assert.Equal(3, await Entry.RunCliAsync(["--unknown-flag"], errOut, errErr, store: store, baselineManager: baselineMgr, token: ct));

            // 3. Clean scan returns 0 and saves baseline for next step
            var cleanRecord = BuildStoredRecord("cli-clean-1", DateTimeOffset.UtcNow, 0, "clean", Environment.MachineName);
            baselineMgr.SaveBaseline(cleanRecord.Report);

            var cleanOut = new StringWriter();
            var cleanErr = new StringWriter();
            var cleanCode = await Entry.RunCliAsync(
                ["--scan"],
                cleanOut,
                cleanErr,
                scanExecutor: (_, _) => Task.FromResult(cleanRecord),
                store: store,
                baselineManager: baselineMgr,
                token: ct);
            Assert.Equal(0, cleanCode);
            Assert.Contains("cli-clean-1", cleanOut.ToString(), StringComparison.Ordinal);

            // 4. Suspicious scan + --export-json + --redact + --diff-baseline returns 2 and writes redacted JSON
            var suspiciousEv = new Evidence("user-files", "collected", "executable")
            {
                Name = "xenos64.exe",
                FullPath = $@"C:\Users\{Environment.UserName}\Desktop\xenos64.exe",
                Signature = "digest-mismatch"
            };
            var suspiciousRecord = BuildStoredRecord("cli-susp-2", DateTimeOffset.UtcNow, 75, "review_required", Environment.MachineName, suspiciousEv);
            var exportPath = Path.Combine(tempRoot, "cli-export.json");

            var suspOut = new StringWriter();
            var suspErr = new StringWriter();
            var suspCode = await Entry.RunCliAsync(
                ["--scan", "--export-json", exportPath, "--redact", "--diff-baseline"],
                suspOut,
                suspErr,
                scanExecutor: (_, _) => Task.FromResult(suspiciousRecord),
                store: store,
                baselineManager: baselineMgr,
                token: ct);

            Assert.Equal(2, suspCode);
            Assert.Contains("BaselineDiff:", suspOut.ToString(), StringComparison.Ordinal);
            Assert.True(File.Exists(exportPath));

            var exported = File.ReadAllText(exportPath);
            using var parsed = JsonDocument.Parse(exported);
            Assert.Equal(JsonValueKind.Object, parsed.RootElement.ValueKind);
            if (!string.IsNullOrWhiteSpace(Environment.UserName) && Environment.UserName.Length >= 2)
                Assert.DoesNotContain(Environment.UserName, exported, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    private sealed class InMemoryPrivacyRegistryStore : IPrivacyRegistryStore
    {
        private readonly Dictionary<(bool LocalMachine, string SubKey, string ValueName), int> _values = new();

        internal void Seed(bool localMachine, string subKey, string valueName, int value) =>
            _values[(localMachine, subKey.ToUpperInvariant(), valueName.ToUpperInvariant())] = value;

        public (bool Exists, int? Value) ReadDword(bool localMachine, string subKey, string valueName)
        {
            var key = (localMachine, subKey.ToUpperInvariant(), valueName.ToUpperInvariant());
            return _values.TryGetValue(key, out var val) ? (true, val) : (false, null);
        }

        public bool TryWriteDword(bool localMachine, string subKey, string valueName, int value, out string? error)
        {
            error = null;
            _values[(localMachine, subKey.ToUpperInvariant(), valueName.ToUpperInvariant())] = value;
            return true;
        }

        public bool TryDeleteValue(bool localMachine, string subKey, string valueName, out string? error)
        {
            error = null;
            _values.Remove((localMachine, subKey.ToUpperInvariant(), valueName.ToUpperInvariant()));
            return true;
        }
    }
}
