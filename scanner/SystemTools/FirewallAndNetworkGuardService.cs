using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.RegularExpressions;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record FirewallRuleEntry(
    string RuleName,
    string Direction,
    string Action,
    string Program,
    bool Enabled);

internal sealed record FirewallOperationResult(
    bool Success,
    string RuleName,
    string Message);

internal sealed record LanDeviceEntry(
    string IpAddress,
    string MacAddress,
    string Type,
    string? Hostname = null);

internal sealed record GamePingTarget(
    string TargetName,
    string Host);

internal sealed record GamePingResult(
    string TargetName,
    string Host,
    double? AvgMs,
    double? MinMs,
    double? MaxMs,
    double? JitterMs,
    double PacketLossPercent);

internal sealed partial class FirewallAndNetworkGuardService
{
    internal const string RulePrefix = "Fosheptic-Block-";

    private static readonly HashSet<string> CriticalSystemBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe",
        "lsass.exe",
        "csrss.exe",
        "explorer.exe",
        "system",
        "wininit.exe",
        "services.exe",
        "smss.exe",
        "winlogon.exe",
        "dwm.exe",
        "ntoskrnl.exe"
    };

    internal static readonly IReadOnlyList<GamePingTarget> DefaultGameTargets =
    [
        new("Valorant / Riot", "162.249.72.1"),
        new("Valve / CS2", "146.66.152.1"),
        new("Cloudflare", "1.1.1.1"),
        new("Google", "8.8.8.8"),
        new("Quad9", "9.9.9.9")
    ];

    internal static bool IsCriticalWindowsBinary(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath))
            return true;

        var trimmed = exePath.Trim().Trim('"');
        var fileName = Path.GetFileName(trimmed);
        if (string.IsNullOrWhiteSpace(fileName))
            return true;

        return CriticalSystemBinaries.Contains(fileName) ||
               CriticalSystemBinaries.Contains(Path.GetFileNameWithoutExtension(fileName));
    }

    internal static string BuildRuleName(string exePath)
    {
        var baseName = Path.GetFileNameWithoutExtension(exePath.Trim().Trim('"'));
        var sanitized = Regex.Replace(baseName, @"[^A-Za-z0-9_.-]", "_");
        if (string.IsNullOrWhiteSpace(sanitized))
            sanitized = "app";
        return $"{RulePrefix}{sanitized}";
    }

    internal static ProcessStartInfo? BuildBlockFirewallStartInfo(string exePath, string ruleName)
    {
        if (string.IsNullOrWhiteSpace(exePath) || exePath.Any(char.IsControl) ||
            string.IsNullOrWhiteSpace(ruleName) || ruleName.Any(char.IsControl))
        {
            return null;
        }

        var netsh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe");
        var fullExe = Path.GetFullPath(exePath.Trim().Trim('"'));

        var psi = new ProcessStartInfo
        {
            FileName = netsh,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("advfirewall");
        psi.ArgumentList.Add("firewall");
        psi.ArgumentList.Add("add");
        psi.ArgumentList.Add("rule");
        psi.ArgumentList.Add($"name={ruleName}");
        psi.ArgumentList.Add("dir=out");
        psi.ArgumentList.Add("action=block");
        psi.ArgumentList.Add($"program={fullExe}");
        psi.ArgumentList.Add("enable=yes");
        return psi;
    }

    internal static ProcessStartInfo? BuildUnblockFirewallStartInfo(string ruleName)
    {
        if (string.IsNullOrWhiteSpace(ruleName) || ruleName.Any(char.IsControl) ||
            !ruleName.StartsWith(RulePrefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var netsh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe");
        var psi = new ProcessStartInfo
        {
            FileName = netsh,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("advfirewall");
        psi.ArgumentList.Add("firewall");
        psi.ArgumentList.Add("delete");
        psi.ArgumentList.Add("rule");
        psi.ArgumentList.Add($"name={ruleName}");
        return psi;
    }

    internal async Task<FirewallOperationResult> BlockExecutableInternetAsync(
        string exePath,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(exePath) || exePath.Any(char.IsControl))
            return new FirewallOperationResult(false, string.Empty, "Invalid executable path.");

        if (IsCriticalWindowsBinary(exePath))
            return new FirewallOperationResult(false, string.Empty, "Refused to block critical Windows OS binary.");

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(exePath.Trim().Trim('"'));
        }
        catch (Exception ex)
        {
            return new FirewallOperationResult(false, string.Empty, $"Invalid path: {ex.Message}");
        }

        if (!File.Exists(fullPath))
            return new FirewallOperationResult(false, string.Empty, "Target executable does not exist on disk.");

        var ruleName = BuildRuleName(fullPath);
        var psi = BuildBlockFirewallStartInfo(fullPath, ruleName);
        if (psi is null)
            return new FirewallOperationResult(false, ruleName, "Failed to construct netsh command.");

        var (ok, stdout, stderr) = await RunProcessAsync(psi, cancellationToken).ConfigureAwait(false);
        return ok
            ? new FirewallOperationResult(true, ruleName, $"Blocked outbound internet for {Path.GetFileName(fullPath)} ({ruleName}).")
            : new FirewallOperationResult(false, ruleName, string.IsNullOrWhiteSpace(stderr) ? stdout : stderr);
    }

    internal async Task<FirewallOperationResult> UnblockExecutableInternetAsync(
        string ruleName,
        CancellationToken cancellationToken = default)
    {
        var psi = BuildUnblockFirewallStartInfo(ruleName);
        if (psi is null)
            return new FirewallOperationResult(false, ruleName ?? string.Empty, "Invalid or non-Fosheptic firewall rule name.");

        var (ok, stdout, stderr) = await RunProcessAsync(psi, cancellationToken).ConfigureAwait(false);
        return ok
            ? new FirewallOperationResult(true, ruleName, $"Removed firewall rule {ruleName}.")
            : new FirewallOperationResult(false, ruleName, string.IsNullOrWhiteSpace(stderr) ? stdout : stderr);
    }

    internal async Task<IReadOnlyList<FirewallRuleEntry>> ListFoshepticFirewallRulesAsync(
        CancellationToken cancellationToken = default)
    {
        var netsh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe");
        if (!File.Exists(netsh))
            return [];

        var psi = new ProcessStartInfo
        {
            FileName = netsh,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("advfirewall");
        psi.ArgumentList.Add("firewall");
        psi.ArgumentList.Add("show");
        psi.ArgumentList.Add("rule");
        psi.ArgumentList.Add("name=all");
        psi.ArgumentList.Add("verbose");

        var (ok, stdout, _) = await RunProcessAsync(psi, cancellationToken).ConfigureAwait(false);
        if (!ok && string.IsNullOrWhiteSpace(stdout))
            return [];

        return ParseFoshepticFirewallRules(stdout);
    }

    internal static IReadOnlyList<FirewallRuleEntry> ParseFoshepticFirewallRules(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
            return [];

        var rules = new List<FirewallRuleEntry>();
        string? name = null;
        string direction = "Out";
        string action = "Block";
        string program = string.Empty;
        bool enabled = true;

        void Flush()
        {
            if (!string.IsNullOrWhiteSpace(name) &&
                name.StartsWith(RulePrefix, StringComparison.OrdinalIgnoreCase))
            {
                rules.Add(new FirewallRuleEntry(name, direction, action, program, enabled));
            }
            name = null;
            direction = "Out";
            action = "Block";
            program = string.Empty;
            enabled = true;
        }

        using var reader = new StringReader(output);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0)
            {
                Flush();
                continue;
            }

            var colon = trimmed.IndexOf(':');
            if (colon <= 0)
                continue;

            var key = trimmed[..colon].Trim();
            var val = trimmed[(colon + 1)..].Trim();

            if (key.Equals("Rule Name", StringComparison.OrdinalIgnoreCase))
            {
                Flush();
                name = val;
            }
            else if (key.Equals("Enabled", StringComparison.OrdinalIgnoreCase))
            {
                enabled = val.Equals("Yes", StringComparison.OrdinalIgnoreCase);
            }
            else if (key.Equals("Direction", StringComparison.OrdinalIgnoreCase))
            {
                direction = val;
            }
            else if (key.Equals("Action", StringComparison.OrdinalIgnoreCase))
            {
                action = val;
            }
            else if (key.Equals("Program", StringComparison.OrdinalIgnoreCase))
            {
                program = val;
            }
        }

        Flush();
        return rules;
    }

    internal async Task<IReadOnlyList<LanDeviceEntry>> ScanLanDevicesAsync(
        bool resolveHostnames = false,
        CancellationToken cancellationToken = default)
    {
        var arpExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "arp.exe");
        if (!File.Exists(arpExe))
            return [];

        var psi = new ProcessStartInfo
        {
            FileName = arpExe,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("-a");

        var (_, stdout, _) = await RunProcessAsync(psi, cancellationToken).ConfigureAwait(false);
        var entries = ParseArpOutput(stdout);

        if (!resolveHostnames || entries.Count == 0)
            return entries;

        var enriched = new LanDeviceEntry[entries.Count];
        await Parallel.ForEachAsync(
            Enumerable.Range(0, entries.Count),
            new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = cancellationToken },
            async (idx, ct) =>
            {
                var entry = entries[idx];
                string? host = null;
                try
                {
                    using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeoutCts.CancelAfter(400);
                    var dnsTask = Dns.GetHostEntryAsync(entry.IpAddress);
                    var completed = await Task.WhenAny(dnsTask, Task.Delay(400, timeoutCts.Token)).ConfigureAwait(false);
                    if (completed == dnsTask && dnsTask.IsCompletedSuccessfully)
                        host = dnsTask.Result.HostName;
                }
                catch
                {
                    // Reverse DNS is best-effort
                }

                enriched[idx] = entry with { Hostname = host };
            }).ConfigureAwait(false);

        return enriched;
    }

    internal static IReadOnlyList<LanDeviceEntry> ParseArpOutput(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
            return [];

        var list = new List<LanDeviceEntry>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        using var reader = new StringReader(output);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var match = ArpLineRegex().Match(line);
            if (!match.Success)
                continue;

            var ip = match.Groups["ip"].Value;
            var mac = match.Groups["mac"].Value.Replace('-', ':').ToUpperInvariant();
            var type = match.Groups["type"].Value.ToLowerInvariant();

            if (mac is "FF:FF:FF:FF:FF:FF" || ip.StartsWith("224.", StringComparison.Ordinal) || ip.StartsWith("239.", StringComparison.Ordinal))
                continue;

            if (seen.Add($"{ip}|{mac}"))
                list.Add(new LanDeviceEntry(ip, mac, type));
        }

        return list;
    }

    internal async Task<IReadOnlyList<GamePingResult>> RunGamePingBenchmarkAsync(
        IReadOnlyList<GamePingTarget>? targetsOverride = null,
        int pingsPerTarget = 4,
        int timeoutMs = 1500,
        CancellationToken cancellationToken = default)
    {
        var targets = targetsOverride ?? DefaultGameTargets;
        var count = Math.Clamp(pingsPerTarget, 1, 10);
        var results = new GamePingResult[targets.Count];

        await Parallel.ForEachAsync(
            Enumerable.Range(0, targets.Count),
            new ParallelOptions { MaxDegreeOfParallelism = 5, CancellationToken = cancellationToken },
            async (idx, ct) =>
            {
                var target = targets[idx];
                var samples = new List<double?>(count);
                using var ping = new Ping();

                for (var i = 0; i < count; i++)
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        var reply = await ping.SendPingAsync(target.Host, timeoutMs).WaitAsync(ct).ConfigureAwait(false);
                        samples.Add(reply.Status == IPStatus.Success ? reply.RoundtripTime : null);
                    }
                    catch
                    {
                        samples.Add(null);
                    }
                }

                results[idx] = ComputePingStats(target.TargetName, target.Host, samples);
            }).ConfigureAwait(false);

        return results;
    }

    internal static GamePingResult ComputePingStats(
        string targetName,
        string host,
        IReadOnlyList<double?> samplesMs)
    {
        if (samplesMs.Count == 0)
            return new GamePingResult(targetName, host, null, null, null, null, 100.0);

        var ok = samplesMs.Where(static s => s.HasValue).Select(static s => s!.Value).ToList();
        var loss = Math.Round(((samplesMs.Count - ok.Count) / (double)samplesMs.Count) * 100.0, 1);

        if (ok.Count == 0)
            return new GamePingResult(targetName, host, null, null, null, null, loss);

        var avg = Math.Round(ok.Average(), 2);
        var min = Math.Round(ok.Min(), 2);
        var max = Math.Round(ok.Max(), 2);

        double jitter = 0;
        if (ok.Count > 1)
        {
            var diffs = 0.0;
            for (var i = 1; i < ok.Count; i++)
                diffs += Math.Abs(ok[i] - ok[i - 1]);
            jitter = Math.Round(diffs / (ok.Count - 1), 2);
        }

        return new GamePingResult(targetName, host, avg, min, max, jitter, loss);
    }

    private static async Task<(bool Success, string StdOut, string StdErr)> RunProcessAsync(
        ProcessStartInfo psi,
        CancellationToken cancellationToken)
    {
        try
        {
            using var proc = Process.Start(psi);
            if (proc is null)
                return (false, string.Empty, "Failed to start process.");

            var outTask = proc.StandardOutput.ReadToEndAsync(cancellationToken);
            var errTask = proc.StandardError.ReadToEndAsync(cancellationToken);
            await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            return (proc.ExitCode == 0, await outTask.ConfigureAwait(false), await errTask.ConfigureAwait(false));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return (false, string.Empty, ex.Message);
        }
    }

    [GeneratedRegex(@"^\s*(?<ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?<mac>[0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(?<type>\w+)", RegexOptions.CultureInvariant)]
    private static partial Regex ArpLineRegex();
}
