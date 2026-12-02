using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using Microsoft.Win32;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    private static async Task<Collection> DefenderEvidence(CancellationToken token)
    {
        string[] fields = ["AMServiceEnabled", "AntivirusEnabled", "RealTimeProtectionEnabled", "IsTamperProtected"];
        var start = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell", "v1.0", "powershell.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-Command",
            "$s=Get-MpComputerStatus -ErrorAction Stop; " +
            "foreach($n in 'AMServiceEnabled','AntivirusEnabled','RealTimeProtectionEnabled','IsTamperProtected') " +
            "{ $v=$s.$n; if($null -ne $v) { Write-Output ($n+'='+$v) } } " +
            "try { $p=Get-MpPreference -ErrorAction Stop; " +
            "foreach($x in @($p.ExclusionPath)) { if($x) { Write-Output ('EXCL_PATH='+$x) } } " +
            "foreach($x in @($p.ExclusionProcess)) { if($x) { Write-Output ('EXCL_PROC='+$x) } } " +
            "foreach($x in @($p.ExclusionExtension)) { if($x) { Write-Output ('EXCL_EXT='+$x) } } " +
            "} catch {}" })
            start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new IOException("Defender status helper did not start.");
        var outputTask = process.StandardOutput.ReadToEndAsync(token);
        var errorTask = process.StandardError.ReadToEndAsync(token);
        try
        {
            await process.WaitForExitAsync(token);
            var output = await outputTask;
            _ = await errorTask;
            if (process.ExitCode != 0) return new("unavailable", [], "defender_query_failed");
            var records = new List<Evidence>();
            var exclusionCount = 0;
            var seenExclusions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            void AddExclusion(string kind, string rawValue)
            {
                if (exclusionCount >= 20 || string.IsNullOrWhiteSpace(rawValue)) return;
                var clean = new string(rawValue.Where(c => !char.IsControl(c)).ToArray()).Trim();
                if (clean.Length == 0) return;
                if (clean.Length > 512) clean = clean[..512];
                if (!seenExclusions.Add(kind + ":" + clean)) return;
                records.Add(new("defender-status", "collected", "defender-exclusion")
                {
                    Name = kind,
                    FullPath = clean,
                    ObservedAt = DateTimeOffset.UtcNow,
                    Provenance = "windows-defender-exclusions"
                });
                exclusionCount++;
            }

            foreach (var line in output.Split('\n', StringSplitOptions.TrimEntries))
            {
                var parts = line.Split('=', 2);
                if (parts.Length != 2) continue;
                if (fields.Contains(parts[0], StringComparer.Ordinal) && bool.TryParse(parts[1], out var value))
                {
                    records.Add(new("defender-status", "collected", value ? "enabled" : "disabled")
                    {
                        Name = parts[0], ObservedAt = DateTimeOffset.UtcNow, Provenance = "defender-status-cmdlet"
                    });
                }
                else if (parts[0] == "EXCL_PATH") AddExclusion("ExclusionPath", parts[1]);
                else if (parts[0] == "EXCL_PROC") AddExclusion("ExclusionProcess", parts[1]);
                else if (parts[0] == "EXCL_EXT") AddExclusion("ExclusionExtension", parts[1]);
            }

            // Registry fallback for Windows Defender Exclusions (read-only) in case Get-MpPreference hides paths without admin or service response
            foreach (var (sub, kind) in new[] {
                (@"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", "ExclusionPath"),
                (@"SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes", "ExclusionProcess"),
                (@"SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions", "ExclusionExtension") })
            {
                if (exclusionCount >= 20) break;
                try
                {
                    using var key = Registry.LocalMachine.OpenSubKey(sub);
                    if (key is null) continue;
                    foreach (var valueName in key.GetValueNames().Take(32))
                    {
                        AddExclusion(kind, valueName);
                        if (exclusionCount >= 20) break;
                    }
                }
                catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException) { }
            }

            var statusCount = records.Count(r => r.Value is "enabled" or "disabled");
            return statusCount == fields.Length ? new("collected", records) :
                new("limited", records, "defender_fields_unavailable");
        }
        catch (OperationCanceledException)
        {
            if (!process.HasExited) process.Kill();
            throw;
        }
    }
}
