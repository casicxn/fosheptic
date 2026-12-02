using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Text;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    private static async Task<Collection> PowerShellEvidence06(CancellationToken token)
    {
        const int maxTotal = 64;
        var eventRecords = new List<Evidence>(maxTotal);
        var priorityHistory = new List<Evidence>(maxTotal);
        var otherHistory = new List<Evidence>(maxTotal);
        var limited = false;
        var anySource = false;
        foreach (var channel in new[] { "Microsoft-Windows-PowerShell/Operational", "PowerShellCore/Operational" })
        {
            if (eventRecords.Count >= maxTotal) { limited = true; break; }
            try
            {
                const string filter = "*[System[(EventID=4104) and TimeCreated[timediff(@SystemTime)<=7776000000]]]";
                using var reader = new EventLogReader(new EventLogQuery(channel, PathType.LogName, filter) { ReverseDirection = true }) { BatchSize = 8 };
                anySource = true;
                for (var i = 0; i < 64; i++)
                {
                    token.ThrowIfCancellationRequested();
                    if (eventRecords.Count >= maxTotal) { limited = true; break; }
                    using var item = reader.ReadEvent(TimeSpan.FromMilliseconds(150));
                    if (item is null) break;
                    if (item.ProviderName is not ("Microsoft-Windows-PowerShell" or "PowerShellCore")) { limited = true; continue; }
                    var text = WindowsEventProjection.ScriptBlock(item.ToXml());
                    string[] signals = [];
                    string? primaryCmd = null;
                    string? preview = null;
                    if (text is null || text.Length > PowerShellSignalClassifier.MaxCharacters || text.Contains("-----BEGIN CMS-----", StringComparison.Ordinal)) limited = true;
                    else
                    {
                        signals = PowerShellSignalClassifier.Classify(text);
                        primaryCmd = PowerShellSignalClassifier.ExtractPrimaryCommand(text);
                        preview = PowerShellSignalClassifier.SanitizePreview(text);
                    }
                    if (signals.Length == 0)
                        eventRecords.Add(new("powershell-metadata", "collected", "script-block") {
                            Name = primaryCmd, FullPath = preview,
                            ObservedAt = item.TimeCreated?.ToUniversalTime(), Provenance = "windows-powershell-event-log"
                        });
                    else
                        foreach (var signal in signals.Take(maxTotal - eventRecords.Count)) eventRecords.Add(new("powershell-metadata", "collected", signal) {
                            Name = primaryCmd, FullPath = preview,
                            ObservedAt = item.TimeCreated?.ToUniversalTime(), Provenance = "windows-powershell-event-log"
                        });
                    if (i == 63) limited = true;
                }
            }
            catch (EventLogException) { limited = true; }
            catch (UnauthorizedAccessException) { limited = true; }
        }

        // Only the current scanner account's standard ConsoleHost history file is read.
        // History contains recorded text, not reliable per-command execution timestamps.
        var history = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt");
        try
        {
            if (File.Exists(history))
            {
                if (history.StartsWith(@"\\", StringComparison.Ordinal) || HasReparsePoint(history)) limited = true;
                else
                {
                    await using var input = new FileStream(history, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
                        65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
                    const int budget = 64 * 1024;
                    var length = (int)Math.Min(input.Length, budget);
                    var offset = Math.Max(0, input.Length - length);
                    input.Position = offset;
                    var bytes = new byte[length];
                    await input.ReadExactlyAsync(bytes, token);
                    anySource = true;
                    var text = Encoding.UTF8.GetString(bytes);
                    if (offset > 0)
                    {
                        limited = true;
                        var firstLine = text.IndexOf('\n');
                        text = firstLine < 0 ? "" : text[(firstLine + 1)..];
                    }
                    var lines = text.Split('\n');
                    if (lines.Length > 128) limited = true;
                    var seenPreviews = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var line in lines.TakeLast(128).Reverse())
                    {
                        token.ThrowIfCancellationRequested();
                        if (line.Length > PowerShellSignalClassifier.MaxCharacters) { limited = true; continue; }
                        var preview = PowerShellSignalClassifier.SanitizePreview(line);
                        if (preview is null || !seenPreviews.Add(preview)) continue;
                        var primaryCmd = PowerShellSignalClassifier.ExtractPrimaryCommand(line);
                        var signals = PowerShellSignalClassifier.Classify(line);
                        if (signals.Length > 0)
                        {
                            foreach (var signal in signals)
                            {
                                if (priorityHistory.Count >= maxTotal) { limited = true; break; }
                                priorityHistory.Add(new("powershell-metadata", "collected", signal) {
                                    Name = primaryCmd, FullPath = preview, Provenance = "windows-powershell-history-file"
                                });
                            }
                        }
                        else if (IsActionableHistoryLine(preview))
                        {
                            if (priorityHistory.Count < maxTotal)
                                priorityHistory.Add(new("powershell-metadata", "collected", "history-command") {
                                    Name = primaryCmd, FullPath = preview, Provenance = "windows-powershell-history-file"
                                });
                            else limited = true;
                        }
                        else if (otherHistory.Count < maxTotal)
                        {
                            otherHistory.Add(new("powershell-metadata", "collected", "history-command") {
                                Name = primaryCmd, FullPath = preview, Provenance = "windows-powershell-history-file"
                            });
                        }
                    }
                }
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException) { limited = true; }

        var records = new List<Evidence>(maxTotal);
        var eventBudget = Math.Max(40, maxTotal - priorityHistory.Count);
        records.AddRange(eventRecords.Take(eventBudget));
        records.AddRange(priorityHistory.Take(maxTotal - records.Count));
        if (records.Count < maxTotal && eventRecords.Count > eventBudget)
            records.AddRange(eventRecords.Skip(eventBudget).Take(maxTotal - records.Count));
        if (records.Count < maxTotal)
            records.AddRange(otherHistory.Take(maxTotal - records.Count));
        if (eventRecords.Count + priorityHistory.Count + otherHistory.Count > records.Count)
            limited = true;

        return !anySource ? new("unavailable", [], "source_missing") :
            new("limited", records, records.Count >= maxTotal ? "record_limit" : limited ? "query_limit" : "scope_limited");
    }

    private static bool IsActionableHistoryLine(string preview)
    {
        string[] keywords = [
            ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".asi", "http", "iex", "irm",
            "remove-item", "clear-", "wevtutil", "set-mppreference", "add-mppreference",
            "start-process", "invoke-", "sc ", "reg ", "fsutil", "vssadmin", "cipher", "sdelete"
        ];
        return keywords.Any(k => preview.Contains(k, StringComparison.OrdinalIgnoreCase));
    }
}
