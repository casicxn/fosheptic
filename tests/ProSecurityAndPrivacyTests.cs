using System.Text;
using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Tests;

public sealed class ProSecurityAndPrivacyTests
{
    [Fact]
    public void StartupAndHostsGuard_detects_new_run_entries_and_hosts_changes_and_restores_backup()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"fosh-guard-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            var baselinePath = Path.Combine(tempRoot, "baseline.json");
            var hostsPath = Path.Combine(tempRoot, "hosts");
            var hostsBackupPath = Path.Combine(tempRoot, "hosts.bak");

            File.WriteAllText(hostsPath, """
                # Default hosts file
                127.0.0.1 localhost
                """);

            var fakeReg = new InMemoryGuardRegistryStore();
            fakeReg.Add(false, StartupAndHostsGuardService.RunSubKey, "OneDrive", "\"C:\\OneDrive.exe\"");

            var guard = new StartupAndHostsGuardService(fakeReg, baselinePath, hostsPath, hostsBackupPath);
            var baseline = guard.CaptureBaseline();
            Assert.Single(baseline.StartupEntries);
            Assert.Single(baseline.HostsLines);

            // Comment-only edit should not trigger HostsModified
            File.AppendAllText(hostsPath, "\n# Just a comment\n");
            var cleanCheck = guard.CheckForChanges();
            Assert.True(cleanCheck.HasBaseline);
            Assert.Empty(cleanCheck.NewStartupEntries);
            Assert.False(cleanCheck.HostsModified);

            // Add unauthorized startup entry + malicious hosts redirect
            fakeReg.Add(true, StartupAndHostsGuardService.HklmRunSubKey, "RogueUpdater", @"C:\Temp\rogue.exe");
            File.AppendAllText(hostsPath, "198.51.100.10 login.microsoftonline.com\n");

            var dirtyCheck = guard.CheckForChanges();
            Assert.Single(dirtyCheck.NewStartupEntries);
            Assert.Equal("RogueUpdater", dirtyCheck.NewStartupEntries[0].ValueName);
            Assert.True(dirtyCheck.HostsModified);
            Assert.Single(dirtyCheck.AddedHostsLines);
            Assert.Contains("login.microsoftonline.com", dirtyCheck.AddedHostsLines[0]);

            // Block unauthorized entry & restore hosts
            var blockRes = guard.BlockStartupEntry(dirtyCheck.NewStartupEntries[0]);
            Assert.True(blockRes.Success, blockRes.Message);

            var restoreRes = guard.RestoreHostsBackup();
            Assert.True(restoreRes.Success, restoreRes.Message);

            var afterRestore = guard.CheckForChanges();
            Assert.Empty(afterRestore.NewStartupEntries);
            Assert.False(afterRestore.HostsModified);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task FirewallAndNetworkGuard_protects_critical_binaries_parses_arp_and_computes_ping_jitter()
    {
        var svc = new FirewallAndNetworkGuardService();

        Assert.True(FirewallAndNetworkGuardService.IsCriticalWindowsBinary(@"C:\Windows\System32\svchost.exe"));
        Assert.True(FirewallAndNetworkGuardService.IsCriticalWindowsBinary(@"C:\Windows\System32\lsass.exe"));
        Assert.True(FirewallAndNetworkGuardService.IsCriticalWindowsBinary(@"C:\Windows\explorer.exe"));
        Assert.False(FirewallAndNetworkGuardService.IsCriticalWindowsBinary(@"C:\Tools\sample.exe"));

        var blockedCritical = await svc.BlockExecutableInternetAsync(
            @"C:\Windows\System32\svchost.exe",
            TestContext.Current.CancellationToken);
        Assert.False(blockedCritical.Success);
        Assert.Contains("critical Windows OS binary", blockedCritical.Message, StringComparison.OrdinalIgnoreCase);

        var psi = FirewallAndNetworkGuardService.BuildBlockFirewallStartInfo(
            @"C:\Tools\My App.exe",
            FirewallAndNetworkGuardService.BuildRuleName(@"C:\Tools\My App.exe"));
        Assert.NotNull(psi);
        Assert.False(psi!.UseShellExecute);
        Assert.True(psi.CreateNoWindow);
        Assert.Contains("name=Fosheptic-Block-My_App", psi.ArgumentList);
        Assert.Contains("action=block", psi.ArgumentList);

        const string arpSample = """
            Interface: 192.168.1.50 --- 0x10
              Internet Address      Physical Address      Type
              192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
              192.168.1.255         ff-ff-ff-ff-ff-ff     static
              224.0.0.22            01-00-5e-00-00-16     static
              192.168.1.100         11-22-33-44-55-66     static
            """;

        var lan = FirewallAndNetworkGuardService.ParseArpOutput(arpSample);
        Assert.Equal(2, lan.Count);
        Assert.Equal("192.168.1.1", lan[0].IpAddress);
        Assert.Equal("AA:BB:CC:DD:EE:FF", lan[0].MacAddress);
        Assert.Equal("dynamic", lan[0].Type);

        var pingStats = FirewallAndNetworkGuardService.ComputePingStats("Cloudflare", "1.1.1.1", [10.0, 14.0, null, 12.0]);
        Assert.Equal(12.0, pingStats.AvgMs);
        Assert.Equal(10.0, pingStats.MinMs);
        Assert.Equal(14.0, pingStats.MaxMs);
        Assert.Equal(3.0, pingStats.JitterMs);
        Assert.Equal(25.0, pingStats.PacketLossPercent);
    }

    [Fact]
    public void PrivacyAndBrowserAudit_scans_extensions_applies_and_restores_privacy_toggles_and_detects_usb_threats()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"fosh-priv-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            // Browser extensions
            var chromeUserRoot = Path.Combine(tempRoot, "Chrome", "User Data");
            var riskyExtDir = Path.Combine(chromeUserRoot, "Default", "Extensions", "badext123", "1.0.0");
            var safeExtDir = Path.Combine(chromeUserRoot, "Default", "Extensions", "safeext456", "2.1.0");
            Directory.CreateDirectory(riskyExtDir);
            Directory.CreateDirectory(safeExtDir);

            File.WriteAllText(Path.Combine(riskyExtDir, "manifest.json"), """
                {
                  "name": "Free VPN Stealer",
                  "version": "1.0.0",
                  "permissions": ["webRequestBlocking", "cookies", "<all_urls>"]
                }
                """);
            File.WriteAllText(Path.Combine(safeExtDir, "manifest.json"), """
                {
                  "name": "JSON Formatter",
                  "version": "2.1.0",
                  "permissions": ["storage"]
                }
                """);

            var fakeReg = new InMemoryPrivacyShieldRegistryStore();
            fakeReg.Set(false, PrivacyAndBrowserAuditService.AdvertisingSubKey, "Enabled", 1);

            var backupPath = Path.Combine(tempRoot, "privacy-backup.json");
            var audit = new PrivacyAndBrowserAuditService(fakeReg, backupPath);

            var exts = audit.ScanBrowserExtensions([("Chrome", chromeUserRoot)]);
            Assert.Equal(2, exts.Count);
            Assert.True(exts[0].IsHighRisk);
            Assert.Equal("Free VPN Stealer", exts[0].Name);
            Assert.False(exts[1].IsHighRisk);

            // Privacy shield apply + restore
            var applyRes = audit.ApplyPrivacyToggles(new PrivacyToggleState(
                TelemetryDisabled: true,
                AdvertisingIdDisabled: true,
                ActivityHistoryDisabled: true,
                TailoredExperiencesDisabled: true,
                BingWebSearchDisabled: true));
            Assert.True(applyRes.Success, applyRes.Message);
            Assert.True(File.Exists(backupPath));

            var state = audit.GetPrivacyToggles();
            Assert.True(state.TelemetryDisabled);
            Assert.True(state.AdvertisingIdDisabled);
            Assert.True(state.ActivityHistoryDisabled);
            Assert.True(state.TailoredExperiencesDisabled);
            Assert.True(state.BingWebSearchDisabled);

            var restoreRes = audit.RestorePrivacyDefaults();
            Assert.True(restoreRes.Success, restoreRes.Message);
            var restored = audit.GetPrivacyToggles();
            Assert.False(restored.TelemetryDisabled);
            Assert.False(restored.AdvertisingIdDisabled);
            Assert.Equal((true, 1), fakeReg.ReadDword(false, PrivacyAndBrowserAuditService.AdvertisingSubKey, "Enabled"));

            // USB Shield
            var usbRoot = Path.Combine(tempRoot, "usb");
            Directory.CreateDirectory(usbRoot);
            File.WriteAllText(Path.Combine(usbRoot, "notes.txt"), "safe");
            File.WriteAllText(Path.Combine(usbRoot, "autorun.inf"), "[AutoRun]\nopen=payload.exe");
            File.WriteAllText(Path.Combine(usbRoot, "Invoice.pdf.exe"), "MZ");
            var hiddenLnk = Path.Combine(usbRoot, "Drive.lnk");
            File.WriteAllBytes(hiddenLnk, Encoding.ASCII.GetBytes("L"));
            File.SetAttributes(hiddenLnk, FileAttributes.Hidden);

            var usbFindings = PrivacyAndBrowserAuditService.ScanRemovableDrive(usbRoot);
            Assert.Equal(3, usbFindings.Count);
            Assert.Contains(usbFindings, f => f.Category == "autorun-inf");
            Assert.Contains(usbFindings, f => f.Category == "double-extension");
            Assert.Contains(usbFindings, f => f.Category == "hidden-lnk" && f.IsHidden);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void CameraAndMic_deduplicates_versioned_apps_cross_verifies_wasapi_and_sorts_active_first()
    {
        var tOld = new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);
        var tNew = new DateTimeOffset(2026, 12, 9, 10, 0, 0, TimeSpan.Zero);

        Assert.True(PrivacyAndBrowserAuditService.IsConsentEntryActive(100, 0));
        Assert.True(PrivacyAndBrowserAuditService.IsConsentEntryActive(200, 150));
        Assert.False(PrivacyAndBrowserAuditService.IsConsentEntryActive(200, 250));
        Assert.False(PrivacyAndBrowserAuditService.IsConsentEntryActive(0, 0));

        var rawEntries = new[]
        {
            new PrivacyDeviceAccessEntry("microphone", @"C:\Users\demo\AppData\Local\Discord\app-1.0.9268\Discord.exe", false, false, tOld, tOld),
            new PrivacyDeviceAccessEntry("microphone", @"C:\Users\demo\AppData\Local\Discord\app-1.0.9271\Discord.exe", false, false, tNew, tNew),
            new PrivacyDeviceAccessEntry("webcam", @"C:\Program Files\OBS\obs64.exe", false, true, tOld, null),
            new PrivacyDeviceAccessEntry("microphone", @"C:\Program Files\Zoom\Zoom.exe", false, false, tNew, tNew)
        };

        var activeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Discord" };
        var activePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var result = PrivacyAndBrowserAuditService.DeduplicateAndSortDeviceEntries(rawEntries, activeNames, activePaths);

        // Stale Discord version deduplicated; 3 entries remain (Discord mic active, OBS webcam active, Zoom mic passive)
        Assert.Equal(3, result.Count);
        var discord = Assert.Single(result, e => e.AppIdentifier.Contains("Discord", StringComparison.OrdinalIgnoreCase));
        Assert.True(discord.IsActiveNow);
        Assert.Contains("app-1.0.9271", discord.AppIdentifier);

        // Active apps sorted first
        Assert.True(result[0].IsActiveNow);
        Assert.True(result[1].IsActiveNow);
        Assert.False(result[2].IsActiveNow);
    }

    [Fact]
    public void FindingCleaner_tracks_ActuallyCleanedOnOs_and_decodes_UserAssist_rot13()
    {
        Assert.Equal("Microsoft", FindingCleaner.DecodeRot13("Zvpebfbsg"));
        Assert.True(FindingCleaner.IsDpsTelemetryTarget(new FindingTraceTarget(null, "DPS Service Memory Telemetry", "dps")));

        var tempRoot = Path.Combine(Path.GetTempPath(), $"fosh-clean-os-{Guid.NewGuid():N}");
        var pfDir = Path.Combine(tempRoot, "Prefetch");
        var recentDir = Path.Combine(tempRoot, "Recent");
        var tracesJson = Path.Combine(tempRoot, "cleaned.json");
        Directory.CreateDirectory(pfDir);
        Directory.CreateDirectory(recentDir);

        try
        {
            // Target with NO matching OS artifacts -> ActuallyCleanedOnOs must be false and ClearedKeys empty
            var noMatchRes = FindingCleaner.CleanFindingTracesBatch(
                [new FindingTraceTarget(@"C:\Temp\NonExistentTool.exe", "NonExistentTool.exe", "windows-prefetch")],
                resetUsnJournalIfAdmin: false,
                cleanedTracesPathOverride: tracesJson,
                prefetchDirOverride: pfDir,
                recentDirOverride: recentDir,
                skipRegistryAndUsn: true);

            Assert.False(noMatchRes.ActuallyCleanedOnOs);
            Assert.Equal(0, noMatchRes.CleanedArtifactsCount);
            Assert.Equal(0, noMatchRes.CleanedItemsCount);
            Assert.Empty(noMatchRes.ClearedKeys);
            Assert.False(string.IsNullOrWhiteSpace(noMatchRes.RemainingLockedReason));
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    private sealed class InMemoryGuardRegistryStore : IGuardRegistryStore
    {
        private readonly Dictionary<(bool LocalMachine, string SubKey), Dictionary<string, string>> _store = new();

        public void Add(bool localMachine, string subKeyPath, string valueName, string command)
        {
            var key = (localMachine, subKeyPath.ToLowerInvariant());
            if (!_store.TryGetValue(key, out var dict))
            {
                dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                _store[key] = dict;
            }
            dict[valueName] = command;
        }

        public IReadOnlyList<(string ValueName, string Command)> ReadRunValues(bool localMachine, string subKeyPath)
        {
            if (!_store.TryGetValue((localMachine, subKeyPath.ToLowerInvariant()), out var dict))
                return [];
            return dict.Select(kvp => (kvp.Key, kvp.Value)).ToList();
        }

        public bool TryDeleteValue(bool localMachine, string subKeyPath, string valueName, out string? error)
        {
            error = null;
            if (_store.TryGetValue((localMachine, subKeyPath.ToLowerInvariant()), out var dict))
                dict.Remove(valueName);
            return true;
        }
    }

    private sealed class InMemoryPrivacyShieldRegistryStore : IPrivacyShieldRegistryStore
    {
        private readonly Dictionary<(bool LocalMachine, string SubKey, string ValueName), int> _store = new();

        public void Set(bool localMachine, string subKey, string valueName, int value) =>
            _store[(localMachine, subKey.ToLowerInvariant(), valueName.ToLowerInvariant())] = value;

        public (bool Exists, int? Value) ReadDword(bool localMachine, string subKey, string valueName)
        {
            return _store.TryGetValue((localMachine, subKey.ToLowerInvariant(), valueName.ToLowerInvariant()), out var val)
                ? (true, val)
                : (false, null);
        }

        public bool TryWriteDword(bool localMachine, string subKey, string valueName, int value, out string? error)
        {
            error = null;
            Set(localMachine, subKey, valueName, value);
            return true;
        }

        public bool TryDeleteValue(bool localMachine, string subKey, string valueName, out string? error)
        {
            error = null;
            _store.Remove((localMachine, subKey.ToLowerInvariant(), valueName.ToLowerInvariant()));
            return true;
        }
    }
}
