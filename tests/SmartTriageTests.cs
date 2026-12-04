using Fosheptic.Scanner;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Scanner.Storage;
using Fosheptic.Wire;

namespace Fosheptic.Tests;

public sealed class SmartTriageTests
{
    private static ScanReport BuildReport(params Evidence[] evidence)
    {
        var now = DateTimeOffset.UtcNow;
        return new(2, Scope.Version, now, now, evidence)
        {
            Findings = [],
            Collectors = Scope.ExtendedCollectors.Select(id =>
            {
                var count = evidence.Count(e => e.Source == id);
                return new CollectorResult(id, count == 0 ? "absent" : "collected", count, null);
            }).ToArray()
        };
    }

    [Fact]
    public void Official_windows_and_microsoft_files_are_never_marked_suspicious_or_third_party()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-5);
        var report = BuildReport(
            new("windows-processes", "collected", "process")
            {
                Name = "svchost.exe",
                FullPath = @"C:\Windows\System32\svchost.exe",
                Signature = "trusted-offline",
                RelatedName = "Microsoft Windows",
                ObservedAt = past,
                Provenance = "windows-process-api"
            },
            new("windows-processes", "collected", "process")
            {
                Name = "explorer.exe",
                FullPath = @"C:\Windows\explorer.exe",
                Signature = "trusted-offline",
                RelatedName = "Microsoft Corporation",
                ObservedAt = past,
                Provenance = "windows-process-api"
            },
            new("windows-bam-dam", "collected", "execution-record")
            {
                Name = "winget.exe",
                FullPath = @"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.22.0_x64\winget.exe",
                Signature = "trusted-offline",
                ObservedAt = past,
                Provenance = "windows-bam-registry"
            },
            new("windows-prefetch", "collected", "execution-summary")
            {
                Name = "SVCHOST.EXE-12345678.pf",
                FullPath = @"C:\Windows\Prefetch\SVCHOST.EXE-12345678.pf",
                ObservedAt = past,
                Provenance = "windows-prefetch-directory"
            },
            new("user-files", "collected", "executable")
            {
                Name = "msedge.dll",
                FullPath = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.dll",
                Signature = "trusted-offline",
                RelatedName = "Microsoft Corporation",
                ObservedAt = past,
                Provenance = "user-profile-scan"
            });

        var analysis = EvidenceAnalysis.Create(report);
        Assert.Empty(analysis.Indicators);

        var triage = SmartTriage.Evaluate(report, analysis);
        Assert.Equal(0, triage.RiskScore);
        Assert.Empty(triage.SuspiciousFindings);
        Assert.Empty(triage.ThirdPartyApps);
        Assert.Equal(0, triage.SuspiciousCount);
        Assert.True(triage.WindowsOsCount >= 4);
        Assert.All(triage.AllRows, row =>
        {
            Assert.Equal(FileClassification.WindowsOS, row.Classification);
            Assert.Equal("Verified Windows OS", row.ClassificationLabel);
            Assert.False(string.IsNullOrWhiteSpace(row.ClassificationReason));
        });
    }

    [Fact]
    public void Evaluate_separates_all_five_classification_tiers_with_rich_detail_fields()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-5);
        var report = BuildReport(
            // 1. WindowsOS
            new("windows-processes", "collected", "process")
            {
                Name = "dwm.exe",
                FullPath = @"C:\Windows\System32\dwm.exe",
                Signature = "trusted-offline",
                ObservedAt = past,
                Provenance = "windows-process-api"
            },
            // 2. TrustedThirdParty
            new("download-history", "collected", "executable-download")
            {
                Name = "obs-studio.exe",
                FullPath = @"C:\Users\player\Downloads\obs-studio.exe",
                Signature = "trusted-offline",
                RelatedName = "OBS Project",
                ObservedAt = past,
                Provenance = "windows-downloads-folder"
            },
            // 3. UnsignedSoftware
            new("download-history", "collected", "executable-download")
            {
                Name = "custom_tool.exe",
                FullPath = @"C:\Users\player\Downloads\custom_tool.exe",
                Signature = "unsigned",
                ObservedAt = past,
                Provenance = "windows-downloads-folder"
            },
            // 4. SystemUtility
            new("userassist-history", "collected", "gui-launch")
            {
                Name = "Wireshark.exe",
                FullPath = @"C:\Program Files\Wireshark\Wireshark.exe",
                ObservedAt = past,
                Provenance = "windows-userassist-registry"
            },
            // 5. Suspicious
            new("windows-processes", "collected", "unbacked-exec-memory")
            {
                Name = "TargetApp.exe",
                FullPath = "Unbacked RWX @ 0x7FF00010000 (512 KB) · PE/MZ manual-map",
                ObservedAt = past,
                Provenance = "windows-memory-region-scan"
            });

        var triage = SmartTriage.Evaluate(report);
        Assert.True(triage.WindowsOsCount >= 1);
        Assert.True(triage.TrustedThirdPartyCount >= 1);
        Assert.True(triage.UnsignedSoftwareCount >= 1);
        Assert.True(triage.SystemUtilityCount >= 1);
        Assert.True(triage.SuspiciousCount >= 1);

        Assert.NotEmpty(triage.SuspiciousFindings);
        Assert.All(triage.SuspiciousFindings, f =>
        {
            Assert.False(string.IsNullOrWhiteSpace(f.ClassificationLabel));
            Assert.False(string.IsNullOrWhiteSpace(f.ClassificationReason));
            Assert.False(string.IsNullOrWhiteSpace(f.SourceTitle));
        });

        Assert.Contains(triage.ThirdPartyApps, app => app.DisplayName.Contains("obs-studio", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(triage.ThirdPartyApps, app => app.DisplayName.Contains("dwm", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(".exe", triage.AvailableExtensions);
        Assert.False(string.IsNullOrWhiteSpace(triage.ClipboardReport));
    }

    [Fact]
    public void FilterRows_applies_extension_os_noise_dedup_path_and_search_filters()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-3);
        var report = BuildReport(
            new("download-history", "collected", "executable-download")
            {
                Name = "loader.exe",
                FullPath = @"C:\Users\u\Downloads\loader.exe",
                ObservedAt = past,
                Provenance = "windows-downloads-folder"
            },
            new("amcache-history", "collected", "application-file")
            {
                Name = "loader.exe",
                FullPath = @"C:\Users\u\Downloads\loader.exe",
                ObservedAt = past,
                Provenance = "windows-amcache-hive"
            },
            new("user-files", "collected", "executable")
            {
                Name = "mod.asi",
                FullPath = @"C:\Users\u\Apps\Sample\mod.asi",
                ObservedAt = past,
                Provenance = "user-profile-scan"
            },
            new("windows-prefetch", "collected", "execution-summary")
            {
                Name = "SVCHOST.EXE-AABBCCDD.pf",
                FullPath = @"C:\Windows\Prefetch\SVCHOST.EXE-AABBCCDD.pf",
                ObservedAt = past,
                Provenance = "windows-prefetch-directory"
            },
            new("eventlog-clear-audit", "collected", "security-log-cleared")
            {
                Code = "1102",
                ObservedAt = past,
                Provenance = "windows-security-event-log"
            });

        var triage = SmartTriage.Evaluate(report);

        var onlyAsi = SmartTriage.FilterRows(triage, null, ".asi", null, false, false, false, false);
        Assert.Single(onlyAsi);
        Assert.Equal("mod.asi", onlyAsi[0].Item.Name);

        var hiddenNoise = SmartTriage.FilterRows(triage, null, null, null, false, hideOsNoise: true, deduplicate: false, onlyWithPath: false);
        Assert.DoesNotContain(hiddenNoise, r => r.IsOsNoise);

        var withPathOnly = SmartTriage.FilterRows(triage, null, null, null, false, hideOsNoise: false, deduplicate: false, onlyWithPath: true);
        Assert.All(withPathOnly, r => Assert.False(string.IsNullOrWhiteSpace(r.Item.FullPath)));

        var dedupedLoader = SmartTriage.FilterRows(triage, null, ".exe", "loader", false, false, deduplicate: true, false);
        Assert.Single(dedupedLoader);
    }

    [Fact]
    public void FuzzyMatch_matches_exact_synonym_and_subsequence_queries()
    {
        var exact = SmartTriage.FuzzyMatch("xenos_injector.exe", "xenos", fuzzy: false);
        Assert.NotNull(exact);
        Assert.True(exact!.Matched);

        var synonym = SmartTriage.FuzzyMatch("windows-usn file-deleted sample.dll", "deleted", fuzzy: true);
        Assert.NotNull(synonym);
        Assert.True(synonym!.Matched);

        var miss = SmartTriage.FuzzyMatch("notepad.exe", "kdmapper", fuzzy: true);
        Assert.True(miss is null || !miss.Matched);
    }

    [Fact]
    public void Evaluate_classifies_trusted_third_party_signers_without_promoting_to_suspicious()
    {
        var signers = new[]
        {
            ("chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe", "Google LLC"),
            ("steam.exe", @"C:\Program Files (x86)\Steam\steam.exe", "Valve Corp."),
            ("Discord.exe", @"C:\Users\u\AppData\Local\Discord\Discord.exe", "Discord Inc."),
            ("nvcontainer.exe", @"C:\Program Files\NVIDIA Corporation\NvContainer\nvcontainer.exe", "NVIDIA Corporation"),
            ("rider64.exe", @"C:\Program Files\JetBrains\Rider\bin\rider64.exe", "JetBrains s.r.o."),
            ("obs64.exe", @"C:\Program Files\obs-studio\bin\64bit\obs64.exe", "Hugh Bailey"),
            ("windhawk.exe", @"C:\Program Files\Windhawk\windhawk.exe", "Ramen Software"),
            ("python.exe", @"C:\Users\u\AppData\Local\Programs\Python\Python312\python.exe", "Python Software Foundation")
        };

        var past = DateTimeOffset.UtcNow.AddMinutes(-2);
        var items = signers.Select(s => new Evidence("user-files", "collected", "foreign-module")
        {
            Name = s.Item1,
            FullPath = s.Item2,
            Signature = "trusted-offline",
            RelatedName = s.Item3,
            ObservedAt = past,
            Provenance = "user-profile-scan"
        }).ToArray();

        foreach (var s in signers)
            Assert.True(FileTrust.IsTrustedThirdPartySigner(s.Item3), $"Expected trusted signer match for {s.Item3}");

        var report = BuildReport(items);
        var analysis = EvidenceAnalysis.Create(report);
        var triage = SmartTriage.Evaluate(report, analysis);

        Assert.Equal(0, triage.RiskScore);
        Assert.Empty(triage.SuspiciousFindings);
        Assert.Empty(analysis.Indicators);
        Assert.Equal(signers.Length, triage.TrustedThirdPartyCount);
        Assert.All(triage.AllRows, r => Assert.Equal(FileClassification.TrustedThirdParty, r.Classification));
    }

    [Fact]
    public void Evaluate_keeps_routine_unsigned_standard_dir_items_and_jit_rwx_out_of_suspicious()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-4);
        var report = BuildReport(
            new("windows-processes", "collected", "foreign-module")
            {
                Name = "translucent-windows.dll",
                FullPath = @"C:\ProgramData\Windhawk\Engine\Mods\translucent-windows.dll",
                Signature = "unsigned",
                ObservedAt = past,
                Provenance = "windows-foreign-module-scan"
            },
            new("log-cleaner-traces", "collected", "kernel-service-installed")
            {
                Name = "EasyAntiCheat_EOS",
                FullPath = @"C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.sys",
                ObservedAt = past,
                Provenance = "windows-system-event-log"
            },
            new("user-files", "collected", "packed-unsigned-binary")
            {
                Name = "devpacker.exe",
                FullPath = @"C:\Program Files\DevTool\devpacker.exe",
                Signature = "unsigned",
                RelatedName = "UPX0 - Entropy-7.45",
                ObservedAt = past,
                Provenance = "user-profile-scan"
            },
            new("user-files", "collected", "pe-risky-imports")
            {
                Name = "buildhelper.exe",
                FullPath = @"C:\Users\u\AppData\Local\Programs\BuildSuite\buildhelper.exe",
                Signature = "unsigned",
                RelatedName = "MSVC · ProcessInjection",
                ObservedAt = past,
                Provenance = "user-profile-scan"
            },
            new("windows-processes", "collected", "private-rwx-memory")
            {
                Name = "msedgewebview2",
                RelatedName = @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe",
                FullPath = "0x7FFC74040000 (RWX, 5888 KB)",
                ObservedAt = past,
                Provenance = "windows-memory-region-scan"
            },
            new("windows-processes", "collected", "private-rwx-memory")
            {
                Name = "NVIDIA Overlay",
                RelatedName = @"C:\Program Files\NVIDIA Corporation\NVIDIA app\CEF\NVIDIA Overlay.exe",
                FullPath = "0x7FFCD6B80000 (RWX, 2304 KB)",
                ObservedAt = past,
                Provenance = "windows-memory-region-scan"
            },
            new("windows-processes", "collected", "private-rwx-memory")
            {
                Name = "Discord",
                RelatedName = @"C:\Users\u\AppData\Local\Discord\app-1.0\Discord.exe",
                FullPath = "0x7FFA12340000 (RWX, 1024 KB)",
                ObservedAt = past,
                Provenance = "windows-memory-region-scan"
            });

        var analysis = EvidenceAnalysis.Create(report);
        var triage = SmartTriage.Evaluate(report, analysis);

        Assert.Equal(0, triage.RiskScore);
        Assert.Empty(triage.SuspiciousFindings);
        Assert.Empty(analysis.Indicators);
        Assert.Contains(triage.AllRows, r =>
            r.Item.Name == "translucent-windows.dll" &&
            r.Classification == FileClassification.UnsignedSoftware);
        Assert.Contains(triage.AllRows, r =>
            r.Item.Name == "devpacker.exe" &&
            r.Classification == FileClassification.UnsignedSoftware);
    }

    [Fact]
    public void Evaluate_preserves_high_confidence_and_corroborated_staging_threats()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-2);
        var report = BuildReport(
            new("log-cleaner-traces", "collected", "vulnerable-driver-trace")
            {
                Name = "iqvw64e.sys",
                FullPath = @"C:\Windows\Temp\iqvw64e.sys",
                Signature = "trusted-offline",
                RelatedName = "Intel Corporation",
                ObservedAt = past,
                Provenance = "windows-kernel-driver-audit"
            },
            new("user-files", "collected", "dll-hijack-proxy")
            {
                Name = "dxgi.dll",
                FullPath = @"C:\Users\u\Downloads\dxgi.dll",
                Signature = "unsigned",
                RelatedName = "ExportForwardProxy",
                ObservedAt = past,
                Provenance = "user-profile-scan"
            },
            new("windows-processes", "collected", "unbacked-exec-memory")
            {
                Name = "unknown_host",
                FullPath = "0x7FF00100000 (RWX, 512 KB) · Unbacked PE/MZ header",
                ObservedAt = past,
                Provenance = "windows-memory-region-scan"
            },
            new("user-files", "collected", "packed-unsigned-binary")
            {
                Name = "dropper.exe",
                FullPath = @"C:\Users\u\Downloads\dropper.exe",
                Signature = "unsigned",
                RelatedName = ".vmp0 - Entropy-7.85",
                ObservedAt = past,
                Provenance = "user-profile-scan"
            },
            new("user-files", "collected", "pe-risky-imports")
            {
                Name = "dropper.exe",
                FullPath = @"C:\Users\u\Downloads\dropper.exe",
                Signature = "unsigned",
                RelatedName = "Unknown · ProcessInjection, ProcessHollowing",
                ObservedAt = past,
                Provenance = "windows-downloads-folder"
            });

        var triage = SmartTriage.Evaluate(report);

        Assert.True(triage.RiskScore >= 70);
        Assert.Contains(triage.SuspiciousFindings, f => f.RuleId == "byovd-driver-trace");
        Assert.Contains(triage.SuspiciousFindings, f => f.RuleId == "dll-hijack-proxy");
        Assert.Contains(triage.SuspiciousFindings, f => f.RuleId == "unbacked-exec-memory");
        Assert.Contains(triage.SuspiciousFindings, f => f.RuleId == "packed-unsigned-binary");
        Assert.Contains(triage.SuspiciousFindings, f => f.RuleId == "pe-risky-imports");
    }

    [Fact]
    public void Evaluate_classifies_harddiskvolume_system_paths_and_defender_as_windows_os_and_excludes_from_third_party()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-2);
        var report = BuildReport(
            new("windows-bam-dam", "collected", "execution-summary")
            {
                Name = "svchost.exe",
                FullPath = @"\Device\HarddiskVolume3\Windows\System32\svchost.exe",
                ObservedAt = past,
                Provenance = "windows-bam-registry"
            },
            new("windows-processes", "collected", "process")
            {
                Name = "MsMpEng.exe",
                FullPath = @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25010.7-0\MsMpEng.exe",
                Signature = "trusted-offline",
                RelatedName = "Microsoft Windows Publisher",
                ObservedAt = past,
                Provenance = "windows-process-api"
            },
            new("windows-autoruns", "collected", "autorun-entry")
            {
                Name = "regedit.exe",
                FullPath = @"%SystemRoot%\regedit.exe",
                ObservedAt = past,
                Provenance = "windows-registry-run"
            },
            new("user-files", "collected", "hash_budget")
            {
                Name = "hash-cap-marker",
                ObservedAt = past,
                Provenance = "user-profile-scan"
            },
            new("windows-autoruns", "collected", "autorun-entry")
            {
                Name = "RawRegKey",
                FullPath = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\CustomEntry",
                ObservedAt = past,
                Provenance = "windows-registry-run"
            },
            new("user-files", "collected", "executable")
            {
                Name = "obs64.exe",
                FullPath = @"C:\Program Files\obs-studio\bin\64bit\obs64.exe",
                Signature = "trusted-offline",
                RelatedName = "Hugh Bailey",
                ObservedAt = past,
                Provenance = "user-profile-scan"
            });

        var analysis = EvidenceAnalysis.Create(report);
        var triage = SmartTriage.Evaluate(report, analysis, allowlistRules: []);

        Assert.Empty(triage.SuspiciousFindings);
        Assert.Equal(3, triage.WindowsOsCount);

        var svchostRow = Assert.Single(triage.AllRows, r => r.Item.Name == "svchost.exe");
        Assert.Equal(FileClassification.WindowsOS, svchostRow.Classification);

        var msmpengRow = Assert.Single(triage.AllRows, r => r.Item.Name == "MsMpEng.exe");
        Assert.Equal(FileClassification.WindowsOS, msmpengRow.Classification);

        var regeditRow = Assert.Single(triage.AllRows, r => r.Item.Name == "regedit.exe");
        Assert.Equal(FileClassification.WindowsOS, regeditRow.Classification);

        var thirdPartyNames = triage.ThirdPartyApps.Select(a => a.DisplayName).ToArray();
        Assert.Single(thirdPartyNames);
        Assert.Contains("obs64.exe", thirdPartyNames);
        Assert.DoesNotContain(thirdPartyNames, n => n.Contains("svchost", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(thirdPartyNames, n => n.Contains("MsMpEng", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(thirdPartyNames, n => n.Contains("hash-cap-marker", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Evaluate_deescalates_signed_oem_hardware_drivers_to_system_utility_and_keeps_staged_unsigned_suspicious()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-2);
        var report = BuildReport(
            new("log-cleaner-traces", "collected", "vulnerable-driver-trace")
            {
                Name = "winring0x64.sys",
                FullPath = @"C:\Program Files\LibreHardwareMonitor\winring0x64.sys",
                Signature = "trusted-offline",
                RelatedName = "Noriyuki Miyazaki",
                ObservedAt = past,
                Provenance = "windows-kernel-driver-audit"
            },
            new("amcache-history", "collected", "application-file")
            {
                Name = "rtcore64.sys",
                FullPath = @"C:\Windows\System32\drivers\rtcore64.sys",
                Signature = "trusted-offline",
                RelatedName = "Micro-Star INT'L CO., LTD.",
                ObservedAt = past,
                Provenance = "windows-amcache-hive"
            },
            new("log-cleaner-traces", "collected", "vulnerable-driver-trace")
            {
                Name = "winring0x64.sys",
                FullPath = @"C:\Users\u\Temp\winring0x64.sys",
                Signature = "unsigned",
                ObservedAt = past,
                Provenance = "windows-kernel-driver-audit"
            });

        var analysis = EvidenceAnalysis.Create(report);
        var triage = SmartTriage.Evaluate(report, analysis, allowlistRules: []);

        var signedWinRingRow = Assert.Single(triage.AllRows, r =>
            r.Item.FullPath == @"C:\Program Files\LibreHardwareMonitor\winring0x64.sys");
        Assert.Equal(FileClassification.SystemUtility, signedWinRingRow.Classification);
        Assert.Equal("P2", signedWinRingRow.Priority);
        Assert.False(signedWinRingRow.IsSmartMatch);

        var signedRtCoreRow = Assert.Single(triage.AllRows, r =>
            r.Item.FullPath == @"C:\Windows\System32\drivers\rtcore64.sys");
        Assert.Equal(FileClassification.SystemUtility, signedRtCoreRow.Classification);
        Assert.Equal("P2", signedRtCoreRow.Priority);

        var stagedRow = Assert.Single(triage.AllRows, r =>
            r.Item.FullPath == @"C:\Users\u\Temp\winring0x64.sys");
        Assert.Equal(FileClassification.Suspicious, stagedRow.Classification);
        Assert.Equal("P1", stagedRow.Priority);

        Assert.NotEmpty(triage.SuspiciousFindings);
        Assert.All(triage.SuspiciousFindings, f => Assert.Contains(@"C:\Users\u\Temp\winring0x64.sys", f.Path, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(triage.SuspiciousFindings, f => f.Path.Contains("LibreHardwareMonitor", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(triage.SuspiciousFindings, f => f.Path.Contains("rtcore64", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Evaluate_keeps_system_utilities_out_of_suspicious_findings_honors_allowlist_and_localizes_labels()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-2);
        var rules = new[]
        {
            new AllowlistRule("rule1", AllowlistRuleKind.PathPrefix, @"C:\Users\u\Downloads\AllowedFolder", "dev test", past)
        };

        var report = BuildReport(
            new("userassist-history", "collected", "gui-launch")
            {
                Name = "Wireshark.exe",
                FullPath = @"C:\Program Files\Wireshark\Wireshark.exe",
                ObservedAt = past,
                Provenance = "windows-userassist-registry"
            },
            new("windows-processes", "collected", "process")
            {
                Name = "Procmon64.exe",
                FullPath = @"C:\Tools\Sysinternals\Procmon64.exe",
                Signature = "trusted-offline",
                RelatedName = "Microsoft Corporation",
                ObservedAt = past,
                Provenance = "windows-process-api"
            },
            new("user-files", "collected", "binary-heuristic-match")
            {
                Name = "custom_helper.dll",
                FullPath = @"C:\Users\u\Downloads\AllowedFolder\custom_helper.dll",
                Signature = "unsigned",
                RelatedName = "HeuristicSample",
                ObservedAt = past,
                Provenance = "user-profile-scan"
            });

        var triage = SmartTriage.Evaluate(report, allowlistRules: rules);

        Assert.Equal(0, triage.RiskScore);
        Assert.Empty(triage.SuspiciousFindings);
        Assert.True(triage.SystemUtilityCount >= 1);
        Assert.All(triage.AllRows.Where(r => r.Classification == FileClassification.SystemUtility), r =>
        {
            Assert.False(r.IsSmartMatch);
            Assert.Equal("P2", r.Priority);
        });

        Assert.Equal("Verified Windows OS", SmartTriage.ClassificationLabel(FileClassification.WindowsOS));
        Assert.Equal("Doğrulanmış Windows OS", SmartTriage.GetLocalizedClassificationLabel(FileClassification.WindowsOS, isTurkish: true));
        Assert.Equal("Sistem / Yönetici Aracı", SmartTriage.GetLocalizedClassificationLabel(FileClassification.SystemUtility, isTurkish: true));
        Assert.Equal("Şüpheli / Anomali", SmartTriage.GetLocalizedClassificationLabel(FileClassification.Suspicious, isTurkish: true));
    }

    [Fact]
    public void Evaluate_freshly_formatted_windows_pc_reports_zero_risk_score_and_clean_verdict()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-5);
        var freshPcReport = BuildReport(
            // Event 104 / 1102 log rotation during Windows Setup / Update
            new("eventlog-clear-audit", "collected", "system-log-cleared")
            {
                Code = "104",
                ObservedAt = past,
                Provenance = "windows-system-event-log"
            },
            // Disabled SysMain / low Prefetch on SSD / fresh Windows install
            new("log-cleaner-traces", "collected", "service-stopped")
            {
                Name = "SysMain",
                FullPath = "Telemetry service (SysMain) stopped/disabled on SSD",
                ObservedAt = past,
                Provenance = "windows-service-audit"
            },
            // Routine Event 7045 service install during GPU / driver setup
            new("log-cleaner-traces", "collected", "kernel-service-installed")
            {
                Name = "nvlddmkm_installer",
                FullPath = @"C:\Windows\Temp\nv_installer\setup_svc.exe",
                ObservedAt = past,
                Provenance = "windows-system-event-log"
            },
            // USN journal updates / prefetch cleanup during Windows Update
            new("windows-usn", "collected", "file-modified")
            {
                Name = "msedge.dll",
                FullPath = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.dll",
                RelatedName = "overwritten|extended",
                ObservedAt = past,
                Provenance = "windows-usn-journal"
            },
            new("windows-usn", "collected", "file-deleted")
            {
                Name = "CMD.EXE-11223344.pf",
                FullPath = @"C:\Windows\Prefetch\CMD.EXE-11223344.pf",
                ObservedAt = past,
                Provenance = "windows-usn-journal"
            },
            // Routine PowerShell provisioning / execution policy script
            new("powershell-metadata", "collected", "protection-disable")
            {
                Name = "Set-ExecutionPolicy RemoteSigned",
                FullPath = "Set-ExecutionPolicy -Scope CurrentUser Bypass",
                ObservedAt = past,
                Provenance = "windows-powershell-4104"
            },
            // Defender status check
            new("defender-status", "collected", "enabled")
            {
                Name = "RealTimeProtection",
                ObservedAt = past,
                Provenance = "windows-defender"
            },
            // Signed NVIDIA, Windows, and OEM hardware monitoring drivers + normal app
            new("windows-processes", "collected", "process")
            {
                Name = "nvcontainer.exe",
                FullPath = @"C:\Program Files\NVIDIA Corporation\NvContainer\nvcontainer.exe",
                Signature = "trusted-offline",
                RelatedName = "NVIDIA Corporation",
                ObservedAt = past,
                Provenance = "windows-process-api"
            },
            new("windows-bam-dam", "collected", "execution-summary")
            {
                Name = "svchost.exe",
                FullPath = @"\Device\HarddiskVolume3\Windows\System32\svchost.exe",
                ObservedAt = past,
                Provenance = "windows-bam-registry"
            },
            new("log-cleaner-traces", "collected", "vulnerable-driver-trace")
            {
                Name = "winring0x64.sys",
                FullPath = @"C:\Program Files\LibreHardwareMonitor\winring0x64.sys",
                Signature = "trusted-offline",
                RelatedName = "Noriyuki Miyazaki",
                ObservedAt = past,
                Provenance = "windows-kernel-driver-audit"
            },
            new("user-files", "collected", "executable")
            {
                Name = "PortableHelper.exe",
                FullPath = @"C:\Program Files\PortableHelper\PortableHelper.exe",
                Signature = "unsigned",
                ObservedAt = past,
                Provenance = "user-profile-scan"
            });

        var freshTriage = SmartTriage.Evaluate(freshPcReport, allowlistRules: []);
        Assert.Equal(0, freshTriage.RiskScore);
        Assert.Empty(freshTriage.SuspiciousFindings);
        Assert.Equal("Clean", freshTriage.VerdictLabel);
        Assert.Equal("clean", freshTriage.VerdictKey);

        // 1-2 suspicious findings => Review Recommended
        var reviewReport = BuildReport(
            new Evidence("user-files", "collected", "executable")
            {
                Name = "tampered.dll",
                FullPath = @"C:\Users\u\Downloads\tampered.dll",
                Signature = "digest-mismatch",
                ObservedAt = past,
                Provenance = "user-profile-scan"
            });
        var reviewTriage = SmartTriage.Evaluate(reviewReport, allowlistRules: []);
        Assert.Single(reviewTriage.SuspiciousFindings);
        Assert.Equal("Review Recommended", reviewTriage.VerdictLabel);
        Assert.Equal("review", reviewTriage.VerdictKey);
        Assert.True(reviewTriage.RiskScore > 0);

        // 3+ suspicious findings => Action Needed
        var actionReport = BuildReport(
            new("user-files", "collected", "executable")
            {
                Name = "tampered.dll",
                FullPath = @"C:\Users\u\Downloads\tampered.dll",
                Signature = "digest-mismatch",
                ObservedAt = past,
                Provenance = "user-profile-scan"
            },
            new("windows-processes", "collected", "unbacked-exec-memory")
            {
                Name = "unknown_host",
                FullPath = "0x7FF00100000 (RWX, 512 KB)",
                ObservedAt = past,
                Provenance = "windows-memory-region-scan"
            },
            new("log-cleaner-traces", "collected", "unsigned-kernel-driver")
            {
                Name = "evil_drv.sys",
                FullPath = @"C:\Users\u\Temp\evil_drv.sys",
                Signature = "unsigned",
                ObservedAt = past,
                Provenance = "windows-kernel-driver-audit"
            });
        var actionTriage = SmartTriage.Evaluate(actionReport, allowlistRules: []);
        Assert.True(actionTriage.SuspiciousFindings.Count >= 3);
        Assert.Equal("Action Needed", actionTriage.VerdictLabel);
        Assert.Equal("action", actionTriage.VerdictKey);
    }

    [Fact]
    public void Evaluate_keeps_unsigned_downloads_and_desktop_files_as_unsigned_software_and_signed_apps_protected()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-2);
        var report = BuildReport(
            // Normal unsigned executable in Downloads
            new("download-history", "collected", "executable-download")
            {
                Name = "setup_utility.exe",
                FullPath = @"C:\Users\u\Downloads\setup_utility.exe",
                Signature = "unsigned",
                ObservedAt = past,
                Provenance = "windows-downloads-folder"
            },
            // Standalone packed unsigned tool on Desktop (no risky injection imports)
            new("user-files", "collected", "packed-unsigned-binary")
            {
                Name = "portable_zip.exe",
                FullPath = @"C:\Users\u\Desktop\portable_zip.exe",
                Signature = "unsigned",
                RelatedName = "UPX0 - Entropy-7.50",
                ObservedAt = past,
                Provenance = "windows-desktop-folder"
            },
            // Unsigned DLL matching proxy name in Downloads without tamper proof
            new("user-files", "collected", "executable")
            {
                Name = "dxgi.dll",
                FullPath = @"C:\Users\u\Downloads\dxgi.dll",
                Signature = "unsigned",
                ObservedAt = past,
                Provenance = "windows-downloads-folder"
            },
            // Valid signed app from arbitrary vendor (even matching filename pattern)
            new("windows-processes", "collected", "process")
            {
                Name = "MySignedApp.exe",
                FullPath = @"C:\Users\u\Downloads\MySignedApp.exe",
                Signature = "trusted-offline",
                RelatedName = "Acme Verified Software Ltd",
                ObservedAt = past,
                Provenance = "windows-process-api"
            },
            // Standard software directory unsigned executable even with risky PE API flag
            new("user-files", "collected", "pe-risky-imports")
            {
                Name = "dev_cli.exe",
                FullPath = @"C:\Program Files\DevTools\dev_cli.exe",
                Signature = "unsigned",
                RelatedName = "MSVC · ProcessInjection",
                ObservedAt = past,
                Provenance = "user-profile-scan"
            });

        var triage = SmartTriage.Evaluate(report, allowlistRules: []);
        Assert.Equal(0, triage.RiskScore);
        Assert.Empty(triage.SuspiciousFindings);
        Assert.Equal("Clean", triage.VerdictLabel);

        var downloadsExe = Assert.Single(triage.AllRows, r => r.Item.Name == "setup_utility.exe");
        Assert.Equal(FileClassification.UnsignedSoftware, downloadsExe.Classification);
        Assert.Contains("not necessarily dangerous", downloadsExe.ClassificationReason, StringComparison.OrdinalIgnoreCase);

        var desktopPacked = Assert.Single(triage.AllRows, r => r.Item.Name == "portable_zip.exe");
        Assert.Equal(FileClassification.UnsignedSoftware, desktopPacked.Classification);

        var unsignedDxgi = Assert.Single(triage.AllRows, r => r.Item.Name == "dxgi.dll");
        Assert.Equal(FileClassification.UnsignedSoftware, unsignedDxgi.Classification);

        var signedRow = Assert.Single(triage.AllRows, r => r.Item.Name == "MySignedApp.exe");
        Assert.Equal(FileClassification.TrustedThirdParty, signedRow.Classification);
        Assert.Equal("Safe — Verified App (Keep)", signedRow.SafetyBadge);
        Assert.False(signedRow.SafeToDelete);

        var devCliRow = Assert.Single(triage.AllRows, r => r.Item.Name == "dev_cli.exe");
        Assert.Equal(FileClassification.UnsignedSoftware, devCliRow.Classification);
    }

    [Fact]
    public void GetPlainSafetyGuidance_and_product_metadata_identify_files_cleanly_in_en_and_tr()
    {
        var osEn = SmartTriage.GetPlainSafetyGuidance(FileClassification.WindowsOS, isTurkish: false);
        Assert.Equal("Safe — System File (Do Not Delete)", osEn.SafetyBadge);
        Assert.False(osEn.SafeToDelete);

        var osTr = SmartTriage.GetPlainSafetyGuidance(FileClassification.WindowsOS, isTurkish: true);
        Assert.Equal("Güvenli — Sistem Dosyası (Silmeyin)", osTr.SafetyBadge);
        Assert.False(osTr.SafeToDelete);

        var signedEn = SmartTriage.GetPlainSafetyGuidance(FileClassification.TrustedThirdParty, isTurkish: false);
        Assert.Equal("Safe — Verified App (Keep)", signedEn.SafetyBadge);
        Assert.False(signedEn.SafeToDelete);

        var utilEn = SmartTriage.GetPlainSafetyGuidance(FileClassification.SystemUtility, isTurkish: false);
        Assert.Equal("System / Hardware Tool (Usually Safe)", utilEn.SafetyBadge);
        Assert.False(utilEn.SafeToDelete);

        var unsignedEn = SmartTriage.GetPlainSafetyGuidance(FileClassification.UnsignedSoftware, isTurkish: false);
        Assert.Equal("Unverified File (Check Before Deleting)", unsignedEn.SafetyBadge);
        Assert.True(unsignedEn.SafeToDelete);

        var suspTr = SmartTriage.GetPlainSafetyGuidance(FileClassification.Suspicious, isTurkish: true);
        Assert.Equal("Yüksek Risk — İnceleyin ve Temizleyin", suspTr.SafetyBadge);
        Assert.True(suspTr.SafeToDelete);

        // Live FileVersionInfo check on Windows notepad.exe
        var notepadPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "notepad.exe");
        if (File.Exists(notepadPath))
        {
            var meta = FileTrust.TryReadProductMetadata(notepadPath);
            Assert.False(string.IsNullOrWhiteSpace(meta.CompanyName ?? meta.ProductName));
            var friendly = FileTrust.FormatFriendlyIdentity(notepadPath, "Microsoft Windows");
            Assert.False(string.IsNullOrWhiteSpace(friendly));
        }
    }
}
