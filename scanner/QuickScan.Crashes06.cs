using System.Diagnostics.Eventing.Reader;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    private static Task<Collection> CrashEvidence06(CancellationToken token)
    {
        const string filter = "*[System[((EventID=1000 and Provider[@Name='Application Error']) or (EventID=1001 and Provider[@Name='Windows Error Reporting'])) and TimeCreated[timediff(@SystemTime)<=86400000]]]";
        var records = new List<Evidence>();
        var limited = false;
        try
        {
            using var reader = new EventLogReader(new EventLogQuery("Application", PathType.LogName, filter) { ReverseDirection = true }) { BatchSize = 8 };
            for (var i = 0; i < 48; i++)
            {
                token.ThrowIfCancellationRequested();
                using var item = reader.ReadEvent(TimeSpan.FromMilliseconds(150));
                if (item is null) break;
                if (records.Count == 12) return Task.FromResult(new Collection("limited", records, "record_limit"));
                var projection = WindowsEventProjection.CrashFields(item.ProviderName ?? "", item.Id, item.ToXml());
                if (projection is null || item.TimeCreated is null) { limited = true; continue; }
                records.Add(new("application-events", "collected", "application-crash")
                {
                    Name = projection.Application,
                    RelatedName = projection.Module,
                    Code = projection.ExceptionCode,
                    ObservedAt = item.TimeCreated.Value.ToUniversalTime(),
                    Provenance = item.Id == 1000 ? "windows-application-error-event-log" : "windows-wer-report"
                });
                if (i == 47) limited = true;
            }
        }
        catch (EventLogException error)
        {
            return Task.FromResult(new Collection("unavailable", records,
                error is EventLogNotFoundException ? "source_missing" : "event_log_error"));
        }
        return Task.FromResult(limited ? new Collection("limited", records, "query_limit") :
            new Collection(records.Count == 0 ? "absent" : "collected", records));
    }
}
