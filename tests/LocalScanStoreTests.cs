using System.IO;
using System.Text.Json;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Scanner.Storage;
using Fosheptic.Wire;

namespace Fosheptic.Tests;

public sealed class LocalScanStoreTests
{
    private static ScanReport SampleReport(DateTimeOffset finishedAt, params Evidence[] evidence) =>
        new(2, Scope.Version, finishedAt.AddSeconds(-4), finishedAt, evidence)
        {
            Findings = [],
            Collectors = Scope.ExtendedCollectors.Select(id =>
                new CollectorResult(id, evidence.Any(e => e.Source == id) ? "collected" : "absent",
                    evidence.Count(e => e.Source == id), null)).ToArray()
        };

    [Fact]
    public void Save_List_Load_Delete_and_Export_Import_work_in_isolated_directory()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FoshepticStoreTests-" + Guid.NewGuid().ToString("N"));
        var storeDir = Path.Combine(tempDir, "scans");
        var exportDir = Path.Combine(tempDir, "exports");
        Directory.CreateDirectory(exportDir);
        var exportFile = Path.Combine(exportDir, "exported-scan.json");
        var rawReportFile = Path.Combine(exportDir, "raw-report.json");
        try
        {
            var store = new LocalScanStore(storeDir);
            Assert.Equal(storeDir, store.StorageDirectory);
            Assert.Empty(store.ListSummaries());

            var t1 = DateTimeOffset.UtcNow.AddMinutes(-2);
            var report1 = SampleReport(t1, new Evidence("user-files", "collected", "executable")
            {
                Name = "plugin.asi",
                Signature = "unsigned",
                FullPath = @"C:\Apps\Sample\plugin.asi"
            });
            var analysis1 = EvidenceAnalysis.Create(report1);
            var saved1 = store.Save(report1, analysis1, durationMs: 1234.5);

            var t2 = DateTimeOffset.UtcNow;
            var report2 = SampleReport(t2);
            var analysis2 = EvidenceAnalysis.Create(report2);
            var saved2 = store.Save(report2, analysis2, durationMs: 850.0);

            var summaries = store.ListSummaries();
            Assert.Equal(2, summaries.Count);
            Assert.Equal(saved2.Id, summaries[0].Id);
            Assert.Equal(saved1.Id, summaries[1].Id);

            var loaded = store.Load(saved1.Id);
            Assert.NotNull(loaded);
            Assert.Equal(saved1.Id, loaded!.Id);
            Assert.Single(loaded.Report.Evidence);
            Assert.Equal("plugin.asi", loaded.Report.Evidence[0].Name);

            // Path traversal IDs must be rejected
            Assert.Null(store.Load(@"..\escape"));
            Assert.False(store.Delete(@"..\escape"));

            // Export and Import StoredScanRecord
            store.ExportToFile(loaded, exportFile);
            Assert.True(File.Exists(exportFile));
            var importedRecord = store.ImportFromFile(exportFile);
            Assert.NotNull(importedRecord);
            Assert.Equal(loaded.Report.Evidence.Length, importedRecord!.Report.Evidence.Length);

            // Import raw ScanReport JSON
            File.WriteAllText(rawReportFile, JsonSerializer.Serialize(report1, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
            var importedRaw = store.ImportFromFile(rawReportFile);
            Assert.NotNull(importedRaw);
            Assert.Single(importedRaw!.Report.Evidence);
            Assert.NotEmpty(importedRaw.Analysis.Indicators);

            // Delete
            Assert.True(store.Delete(saved1.Id));
            Assert.Null(store.Load(saved1.Id));
            Assert.Single(store.ListSummaries());
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Save_prunes_oldest_scans_beyond_max_limit()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FoshepticPruneTests-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new LocalScanStore(tempDir);
            var baseTime = DateTimeOffset.UtcNow.AddMinutes(-40);
            for (var i = 0; i < LocalScanStore.MaxStoredScans + 5; i++)
            {
                var rep = SampleReport(baseTime.AddMinutes(i));
                store.Save(rep, EvidenceAnalysis.Create(rep), 100);
            }

            var summaries = store.ListSummaries();
            Assert.Equal(LocalScanStore.MaxStoredScans, summaries.Count);
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }
}
