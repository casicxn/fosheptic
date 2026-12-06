using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace Fosheptic.Scanner.SystemTools;

public sealed record DnsProviderPreset(
    string Id,
    string Name,
    string PrimaryIpv4,
    string SecondaryIpv4,
    string Description);

public sealed record DnsBenchmarkResult(
    DnsProviderPreset Provider,
    double? AverageLatencyMs,
    double? MinLatencyMs,
    double? MaxLatencyMs,
    double? JitterMs,
    double PacketLossPercent,
    int SamplesSent,
    int SamplesSucceeded,
    bool IsReachable);

public sealed record NetworkAdapterDnsInfo(
    string InterfaceName,
    string Description,
    string InterfaceType,
    bool IsDhcpDns,
    IReadOnlyList<string> CurrentDnsServers);

public sealed record DnsAdapterBackupEntry(
    string InterfaceName,
    bool WasDhcp,
    IReadOnlyList<string> PreviousDnsServers);

public sealed record DnsBackupState(
    DateTimeOffset SavedAt,
    IReadOnlyList<DnsAdapterBackupEntry> Adapters);

public sealed record NetworkOperationResult(bool Success, string Message, bool RebootRecommended = false);

public sealed record NetworkRepairStepResult(string StepName, bool Success, string Output);

public sealed record NetworkRepairResult(
    bool AllSucceeded,
    bool RebootRecommended,
    IReadOnlyList<NetworkRepairStepResult> Steps,
    string Summary);

public sealed class NetworkAndDnsTool
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    public static IReadOnlyList<DnsProviderPreset> BuiltInProviders { get; } =
    [
        new("cloudflare", "Cloudflare", "1.1.1.1", "1.0.0.1", "Fast privacy-focused public DNS."),
        new("google", "Google Public DNS", "8.8.8.8", "8.8.4.4", "Global anycast public DNS by Google."),
        new("quad9", "Quad9", "9.9.9.9", "149.112.112.112", "Security-focused DNS with malicious domain blocking."),
        new("adguard", "AdGuard DNS", "94.140.14.14", "94.140.15.15", "Blocks ads, trackers, and phishing domains."),
        new("opendns", "OpenDNS", "208.67.222.222", "208.67.220.220", "Cisco OpenDNS with reliable anycast routing.")
    ];

    public string BackupPath { get; }

    public NetworkAndDnsTool(string? backupPath = null)
    {
        BackupPath = string.IsNullOrWhiteSpace(backupPath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FOSHEPTIC", "backups", "dns-backup.json")
            : backupPath;
    }

    public static DnsBenchmarkResult ComputeLatencyStats(DnsProviderPreset provider, IReadOnlyList<double?> rttSamplesMs)
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(rttSamplesMs);

        var total = rttSamplesMs.Count;
        if (total == 0)
        {
            return new DnsBenchmarkResult(provider, null, null, null, null, 100.0, 0, 0, false);
        }

        var valid = rttSamplesMs.Where(x => x.HasValue && x.Value >= 0).Select(x => x!.Value).ToList();
        var succeeded = valid.Count;
        var lossPct = Math.Round((double)(total - succeeded) / total * 100.0, 1);

        if (succeeded == 0)
        {
            return new DnsBenchmarkResult(provider, null, null, null, null, lossPct, total, 0, false);
        }

        var avg = Math.Round(valid.Average(), 2);
        var min = Math.Round(valid.Min(), 2);
        var max = Math.Round(valid.Max(), 2);

        double jitter = 0;
        if (valid.Count > 1)
        {
            double diffSum = 0;
            for (var i = 1; i < valid.Count; i++)
                diffSum += Math.Abs(valid[i] - valid[i - 1]);
            jitter = Math.Round(diffSum / (valid.Count - 1), 2);
        }

        return new DnsBenchmarkResult(
            Provider: provider,
            AverageLatencyMs: avg,
            MinLatencyMs: min,
            MaxLatencyMs: max,
            JitterMs: jitter,
            PacketLossPercent: lossPct,
            SamplesSent: total,
            SamplesSucceeded: succeeded,
            IsReachable: true);
    }

    public static byte[] BuildDnsQueryPacket(string domain, ushort transactionId = 0x1A2B)
    {
        if (string.IsNullOrWhiteSpace(domain))
            throw new ArgumentException("Domain cannot be empty.", nameof(domain));

        var labels = domain.Trim('.').Split('.', StringSplitOptions.RemoveEmptyEntries);
        using var ms = new MemoryStream(64);
        // Header: ID (2), Flags (2: 0x0100 RD=1), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
        ms.WriteByte((byte)(transactionId >> 8));
        ms.WriteByte((byte)(transactionId & 0xFF));
        ms.WriteByte(0x01);
        ms.WriteByte(0x00);
        ms.WriteByte(0x00);
        ms.WriteByte(0x01);
        ms.Write([0, 0, 0, 0, 0, 0]);

        foreach (var label in labels)
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            if (bytes.Length > 63)
                throw new ArgumentException("DNS label exceeds 63 bytes.", nameof(domain));
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }

        ms.WriteByte(0x00); // Root label
        ms.WriteByte(0x00);
        ms.WriteByte(0x01); // QTYPE = A
        ms.WriteByte(0x00);
        ms.WriteByte(0x01); // QCLASS = IN
        return ms.ToArray();
    }

    /// <summary>
    /// Runs an explicit user-triggered DNS latency benchmark across built-in providers.
    /// Zero background traffic is ever sent unless this method is invoked.
    /// </summary>
    public async Task<IReadOnlyList<DnsBenchmarkResult>> RunDnsBenchmarkAsync(
        int samplesPerProvider = 4,
        int timeoutMs = 1500,
        string probeDomain = "one.one.one.one",
        CancellationToken cancellationToken = default)
    {
        var samples = Math.Clamp(samplesPerProvider, 1, 10);
        var timeout = Math.Clamp(timeoutMs, 300, 5000);
        var results = new List<DnsBenchmarkResult>(BuiltInProviders.Count);

        foreach (var provider in BuiltInProviders)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var rtts = new List<double?>(samples);

            for (var i = 0; i < samples; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var rtt = await ProbeDnsUdpAsync(provider.PrimaryIpv4, probeDomain, timeout, cancellationToken)
                    .ConfigureAwait(false);
                rtts.Add(rtt);
            }

            results.Add(ComputeLatencyStats(provider, rtts));
        }

        return results
            .OrderBy(r => r.IsReachable ? 0 : 1)
            .ThenBy(r => r.PacketLossPercent)
            .ThenBy(r => r.AverageLatencyMs ?? double.MaxValue)
            .ToList();
    }

    public IReadOnlyList<NetworkAdapterDnsInfo> GetActiveAdapters()
    {
        var list = new List<NetworkAdapterDnsInfo>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up)
                    continue;
                if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                    continue;

                var props = ni.GetIPProperties();
                var ipv4Dns = props.DnsAddresses
                    .Where(ip => ip.AddressFamily == AddressFamily.InterNetwork)
                    .Select(ip => ip.ToString())
                    .ToList();

                var isDhcp = false;
                try
                {
                    isDhcp = props.GetIPv4Properties()?.IsDhcpEnabled ?? false;
                }
                catch
                {
                    // Some virtual adapters throw on GetIPv4Properties.
                }

                list.Add(new NetworkAdapterDnsInfo(
                    InterfaceName: ni.Name,
                    Description: ni.Description,
                    InterfaceType: ni.NetworkInterfaceType.ToString(),
                    IsDhcpDns: isDhcp,
                    CurrentDnsServers: ipv4Dns));
            }
        }
        catch
        {
            // Return whatever was enumerated.
        }
        return list;
    }

    public DnsBackupState CaptureAndSaveDnsBackup(bool overwrite = false)
    {
        if (!overwrite && File.Exists(BackupPath))
        {
            var existing = ReadDnsBackup();
            if (existing is not null)
                return existing;
        }

        var entries = GetActiveAdapters()
            .Select(a => new DnsAdapterBackupEntry(a.InterfaceName, a.IsDhcpDns, a.CurrentDnsServers))
            .ToList();

        var state = new DnsBackupState(DateTimeOffset.UtcNow, entries);
        SaveDnsBackup(state);
        return state;
    }

    public DnsBackupState? ReadDnsBackup()
    {
        try
        {
            if (!File.Exists(BackupPath))
                return null;
            var json = File.ReadAllText(BackupPath);
            return JsonSerializer.Deserialize<DnsBackupState>(json, JsonOptions);
        }
        catch
        {
            return null;
        }
    }

    public void SaveDnsBackup(DnsBackupState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var dir = Path.GetDirectoryName(BackupPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);
        File.WriteAllText(BackupPath, JsonSerializer.Serialize(state, JsonOptions));
    }

    public static bool IsValidIpv4(string? address) =>
        !string.IsNullOrWhiteSpace(address) &&
        IPAddress.TryParse(address.Trim(), out var ip) &&
        ip.AddressFamily == AddressFamily.InterNetwork;

    public NetworkOperationResult ApplyDnsPreset(string interfaceName, DnsProviderPreset preset)
    {
        ArgumentNullException.ThrowIfNull(preset);
        return ApplyCustomDns(interfaceName, preset.PrimaryIpv4, preset.SecondaryIpv4);
    }

    public NetworkOperationResult ApplyCustomDns(string interfaceName, string primaryIpv4, string? secondaryIpv4 = null)
    {
        if (string.IsNullOrWhiteSpace(interfaceName))
            return new NetworkOperationResult(false, "Network interface name is required.");
        if (!IsValidIpv4(primaryIpv4))
            return new NetworkOperationResult(false, "Primary DNS must be a valid IPv4 address.");
        if (!string.IsNullOrWhiteSpace(secondaryIpv4) && !IsValidIpv4(secondaryIpv4))
            return new NetworkOperationResult(false, "Secondary DNS must be a valid IPv4 address.");

        CaptureAndSaveDnsBackup(overwrite: false);

        var safeName = interfaceName.Replace("\"", string.Empty, StringComparison.Ordinal).Trim();
        var (ok1, _, err1) = RunSystemTool(
            "netsh.exe",
            $"interface ipv4 set dnsservers name=\"{safeName}\" source=static address={primaryIpv4.Trim()} validate=no",
            4000);

        if (!ok1)
        {
            return new NetworkOperationResult(
                false,
                string.IsNullOrWhiteSpace(err1)
                    ? "Failed to set primary DNS (administrator privileges may be required)."
                    : err1.Trim());
        }

        if (!string.IsNullOrWhiteSpace(secondaryIpv4))
        {
            RunSystemTool(
                "netsh.exe",
                $"interface ipv4 add dnsservers name=\"{safeName}\" address={secondaryIpv4.Trim()} index=2 validate=no",
                4000);
        }

        return new NetworkOperationResult(true, $"DNS updated on \"{safeName}\" ({primaryIpv4.Trim()}).");
    }

    public NetworkOperationResult RestoreDhcpDns(string interfaceName)
    {
        if (string.IsNullOrWhiteSpace(interfaceName))
            return new NetworkOperationResult(false, "Network interface name is required.");

        var safeName = interfaceName.Replace("\"", string.Empty, StringComparison.Ordinal).Trim();
        var (ok, _, err) = RunSystemTool(
            "netsh.exe",
            $"interface ipv4 set dnsservers name=\"{safeName}\" source=dhcp",
            4000);

        return ok
            ? new NetworkOperationResult(true, $"Restored automatic (DHCP) DNS on \"{safeName}\".")
            : new NetworkOperationResult(false, string.IsNullOrWhiteSpace(err) ? "Failed to restore DHCP DNS." : err.Trim());
    }

    public NetworkOperationResult RestoreDnsFromBackup()
    {
        var backup = ReadDnsBackup();
        if (backup is null || backup.Adapters.Count == 0)
            return new NetworkOperationResult(false, "No DNS backup found.");

        var restoredCount = 0;
        var errors = new List<string>();

        foreach (var entry in backup.Adapters)
        {
            if (entry.WasDhcp || entry.PreviousDnsServers.Count == 0)
            {
                var res = RestoreDhcpDns(entry.InterfaceName);
                if (res.Success) restoredCount++;
                else errors.Add($"{entry.InterfaceName}: {res.Message}");
            }
            else
            {
                var primary = entry.PreviousDnsServers[0];
                var secondary = entry.PreviousDnsServers.Count > 1 ? entry.PreviousDnsServers[1] : null;
                var res = ApplyCustomDns(entry.InterfaceName, primary, secondary);
                if (res.Success) restoredCount++;
                else errors.Add($"{entry.InterfaceName}: {res.Message}");
            }
        }

        return errors.Count == 0
            ? new NetworkOperationResult(true, $"Restored DNS settings for {restoredCount} adapter(s).")
            : new NetworkOperationResult(false, string.Join(" | ", errors));
    }

    public NetworkRepairResult RunNetworkRepair()
    {
        var steps = new List<NetworkRepairStepResult>();

        var (dnsOk, dnsOut, dnsErr) = RunSystemTool("ipconfig.exe", "/flushdns", 4000);
        steps.Add(new NetworkRepairStepResult(
            "Flush DNS Resolver Cache",
            dnsOk,
            string.IsNullOrWhiteSpace(dnsOut) ? dnsErr.Trim() : dnsOut.Trim()));

        var (winsockOk, wsOut, wsErr) = RunSystemTool("netsh.exe", "winsock reset", 5000);
        steps.Add(new NetworkRepairStepResult(
            "Reset Winsock Catalog",
            winsockOk,
            string.IsNullOrWhiteSpace(wsOut) ? wsErr.Trim() : wsOut.Trim()));

        var (arpOk, arpOut, arpErr) = RunSystemTool("netsh.exe", "interface ip delete arpcache", 4000);
        steps.Add(new NetworkRepairStepResult(
            "Flush ARP Cache",
            arpOk,
            string.IsNullOrWhiteSpace(arpOut) ? arpErr.Trim() : arpOut.Trim()));

        var allOk = steps.All(s => s.Success);
        var summary = allOk
            ? "Network repair completed (DNS cache, Winsock, ARP cache). A reboot is recommended for Winsock changes."
            : "Network repair finished with some steps requiring administrator privileges.";

        return new NetworkRepairResult(allOk, RebootRecommended: winsockOk, steps, summary);
    }

    private static async Task<double?> ProbeDnsUdpAsync(string dnsIp, string domain, int timeoutMs, CancellationToken ct)
    {
        if (!IPAddress.TryParse(dnsIp, out var ip))
            return null;

        try
        {
            using var udp = new UdpClient(ip.AddressFamily);
            udp.Connect(ip, 53);

            var txId = (ushort)Random.Shared.Next(1, ushort.MaxValue);
            var query = BuildDnsQueryPacket(domain, txId);

            var sw = Stopwatch.StartNew();
            await udp.SendAsync(query, ct).ConfigureAwait(false);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeoutMs);
            var response = await udp.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
            sw.Stop();

            if (response.Buffer.Length >= 12 &&
                response.Buffer[0] == (byte)(txId >> 8) &&
                response.Buffer[1] == (byte)(txId & 0xFF))
            {
                return Math.Round(sw.Elapsed.TotalMilliseconds, 2);
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    private static (bool Success, string StdOut, string StdErr) RunSystemTool(string exeName, string args, int timeoutMs)
    {
        var exePath = Path.Combine(Environment.SystemDirectory, exeName);
        if (!File.Exists(exePath))
            return (false, string.Empty, $"{exeName} not found.");

        try
        {
            var psi = new ProcessStartInfo(exePath, args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Environment.SystemDirectory
            };
            using var proc = Process.Start(psi);
            if (proc is null)
                return (false, string.Empty, "Failed to start system utility.");

            var stdout = proc.StandardOutput.ReadToEnd();
            var stderr = proc.StandardError.ReadToEnd();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(); } catch { }
                return (false, string.Empty, "Timed out.");
            }
            return (proc.ExitCode == 0, stdout, stderr);
        }
        catch (Exception ex) when (ex is Win32Exception or IOException)
        {
            return (false, string.Empty, ex.Message);
        }
    }
}
