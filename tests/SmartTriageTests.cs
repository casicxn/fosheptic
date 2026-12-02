using Fosheptic.Scanner;
using Fosheptic.Scanner.Analysis;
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
}
