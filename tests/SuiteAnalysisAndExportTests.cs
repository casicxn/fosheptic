using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Scanner.Storage;
using Fosheptic.Wire;

namespace Fosheptic.Tests;

public sealed class SuiteAnalysisAndExportTests
{
    private static StoredScanRecord BuildRecord(string id, DateTimeOffset when, int riskScore, string verdict, params Evidence[] evidence)
    {
        var report = new ScanReport(2, Scope.Version, when.AddSeconds(-3), when, evidence)
        {
            Findings = [],
            Collectors = Scope.ExtendedCollectors.Select(cid =>
                new CollectorResult(cid, evidence.Any(e => e.Source == cid) ? "collected" : "absent",
                    evidence.Count(e => e.Source == cid), null)).ToArray()
        };
        var analysis = EvidenceAnalysis.Create(report);
        return new StoredScanRecord(
            id,
            when,
            1250.0,
            "TEST-PC<script>",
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

    [Fact]
    public void AppSettings_defaults_to_english_and_persists_language_in_isolated_file()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FoshepticSettingsTest-" + Guid.NewGuid().ToString("N"));
        var settingsPath = Path.Combine(tempDir, "settings.json");
        try
        {
            var settings = new AppSettings(settingsPath);
            Assert.Equal(settingsPath, settings.FilePath);
            Assert.Equal("en", settings.GetLanguage());

            settings.SetLanguage("tr");
            Assert.True(File.Exists(settingsPath));
            Assert.Equal("tr", new AppSettings(settingsPath).GetLanguage());

            settings.SetLanguage("EN");
            Assert.Equal("en", new AppSettings(settingsPath).GetLanguage());

            // Unknown language falls back safely to en
            settings.SetLanguage("fr");
            Assert.Equal("en", new AppSettings(settingsPath).GetLanguage());
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void ReportExporter_encodes_html_against_xss_and_writes_self_contained_html_and_markdown()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FoshepticExportTest-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempDir);
            var now = DateTimeOffset.UtcNow;
            var xssEvidence = new Evidence("user-files", "collected", "executable")
            {
                Name = "<script>alert('xss')</script>.dll",
                FullPath = @"C:\Temp\evil""><img src=x onerror=alert(1)>.dll",
                Signature = "unsigned",
                ObservedAt = now
            };
            var record = BuildRecord("scan-xss-1", now, 45, "review_required", xssEvidence);

            var htmlEn = ReportExporter.ToHtml(record);
            Assert.Contains("<!DOCTYPE html>", htmlEn, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("<script>alert('xss')</script>", htmlEn, StringComparison.Ordinal);
            Assert.DoesNotContain("<img src=x onerror=", htmlEn, StringComparison.Ordinal);
            Assert.Contains("&lt;script&gt;", htmlEn, StringComparison.Ordinal);
            Assert.DoesNotContain("https://cdn.", htmlEn, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("anti-cheat", htmlEn, StringComparison.OrdinalIgnoreCase);

            var mdEn = ReportExporter.ToMarkdown(record);
            Assert.Contains("# Fosheptic", mdEn, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("scan-xss-1", mdEn, StringComparison.Ordinal);
            Assert.DoesNotContain("anti-cheat", mdEn, StringComparison.OrdinalIgnoreCase);

            var htmlPath = Path.Combine(tempDir, "report.html");
            var mdPath = Path.Combine(tempDir, "report.md");
            ReportExporter.ExportHtmlToFile(record, htmlPath, "en");
            ReportExporter.ExportMarkdownToFile(record, mdPath, "tr");

            Assert.True(File.Exists(htmlPath));
            Assert.True(File.Exists(mdPath));
            Assert.True(new FileInfo(htmlPath).Length > 200);
            Assert.True(new FileInfo(mdPath).Length > 100);
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void FileInspector_computes_hashes_classification_heuristics_intel_matches_and_virustotal_url()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FoshepticInspectorTest-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempDir);
            var filePath = Path.Combine(tempDir, "xenos64.exe");

            var payload = new byte[4096];
            Encoding.ASCII.GetBytes("SetWindowDisplayAffinity ... ImGui::NewFrame ...").CopyTo(payload, 32);
            var pe = new byte[0x400 + payload.Length];
            pe[0] = (byte)'M';
            pe[1] = (byte)'Z';
            BinaryPrimitives.WriteInt32LittleEndian(pe.AsSpan(0x3C, 4), 0x80);
            pe[0x80] = (byte)'P';
            pe[0x81] = (byte)'E';
            BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(0x84 + 2, 2), 1);
            BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(0x84 + 16, 2), 0xF0);
            var sec = 0x84 + 20 + 0xF0;
            Encoding.ASCII.GetBytes(".text\0\0\0").CopyTo(pe.AsSpan(sec, 8));
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(sec + 16, 4), (uint)payload.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(sec + 20, 4), 0x400);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(sec + 36, 4), 0x60000020u);
            payload.CopyTo(pe.AsSpan(0x400));

            File.WriteAllBytes(filePath, pe);

            var expectedSha256 = Convert.ToHexString(SHA256.HashData(pe)).ToLowerInvariant();
            var expectedMd5 = Convert.ToHexString(MD5.HashData(pe)).ToLowerInvariant();

            var result = FileInspector.Inspect(filePath);
            Assert.Equal("xenos64.exe", result.FileName);
            Assert.Equal(pe.Length, result.SizeBytes);
            Assert.Equal(expectedSha256, result.Sha256.ToLowerInvariant());
            Assert.Equal(expectedMd5, result.Md5.ToLowerInvariant());
            Assert.Equal($"https://www.virustotal.com/gui/file/{expectedSha256}", result.VirusTotalUrl.ToLowerInvariant());
            Assert.Equal(FileClassification.Suspicious, result.Classification);
            Assert.False(string.IsNullOrWhiteSpace(result.ClassificationLabel));
            Assert.False(string.IsNullOrWhiteSpace(result.ClassificationReason));
            Assert.NotNull(result.Heuristics);
            Assert.True(result.Heuristics!.IsHeuristicMatch);
            Assert.Contains(result.IntelMatches, m => m.Id == "xenos");
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void ScanDiffer_computes_risk_delta_evidence_and_indicator_changes()
    {
        var t1 = DateTimeOffset.UtcNow.AddHours(-1);
        var t2 = DateTimeOffset.UtcNow;

        var sharedItem = new Evidence("windows-processes", "collected", "process")
        {
            Name = "SampleApp.exe",
            FullPath = @"C:\Users\u\Apps\SampleApp.exe",
            ObservedAt = t1
        };
        var removedItem = new Evidence("defender-status", "collected", "disabled")
        {
            Name = "RealTimeProtectionEnabled",
            ObservedAt = t1
        };
        var addedItem = new Evidence("user-files", "collected", "executable")
        {
            Name = "plugin.asi",
            FullPath = @"C:\Apps\Sample\plugin.asi",
            Signature = "unsigned",
            ObservedAt = t2
        };

        var baseline = BuildRecord("scan-1", t1, 10, "coverage_limited", sharedItem, removedItem);
        var target = BuildRecord("scan-2", t2, 42, "review_required", sharedItem, addedItem);

        var diff = ScanDiffer.Compare(baseline, target);
        Assert.Equal("scan-1", diff.BaselineId);
        Assert.Equal("scan-2", diff.TargetId);
        Assert.Equal(32, diff.RiskScoreDelta);
        Assert.True(diff.VerdictChanged);
        Assert.Single(diff.AddedEvidence);
        Assert.Equal("plugin.asi", diff.AddedEvidence[0].Name);
        Assert.Single(diff.RemovedEvidence);
        Assert.Equal("RealTimeProtectionEnabled", diff.RemovedEvidence[0].Name);
        Assert.Contains(diff.NewIndicators, i => i.Code == "unsigned-binary-review");
        Assert.Contains(diff.ResolvedIndicators, i => i.Code == "protection-disabled");
        Assert.Contains(diff.CollectorChanges, c => c.CollectorId == "user-files" && c.BaselineCount == 0 && c.TargetCount == 1);
    }
}
