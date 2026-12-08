using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

public sealed record SlowStartupAppEntry(
    string Name,
    string? FriendlyName,
    int DegradationTimeMs,
    int TotalTimeMs,
    DateTimeOffset? RecordedAtUtc);

public sealed record BootPerformanceReport(
    bool Available,
    DateTimeOffset? LastBootTimeUtc,
    int? BootDurationMs,
    int? MainPathBootTimeMs,
    int? BootPostBootTimeMs,
    IReadOnlyList<SlowStartupAppEntry> SlowStartupApps,
    string Summary);

public sealed record DiskBenchmarkResult(
    string DriveRoot,
    double WriteMBps,
    double ReadMBps,
    int SizeMb,
    double ElapsedSeconds,
    string? Error);

public sealed record BackupInstalledProgramEntry(
    string DisplayName,
    string? DisplayVersion,
    string? Publisher,
    string? InstallDate);

public sealed record PreFormatBackupResult(
    bool Success,
    string BackupFolder,
    IReadOnlyList<string> ExportedFiles,
    int InstalledProgramCount,
    string Summary);

public sealed class BootAndDiskBenchmarkService
{
    private const string DiagnosticsPerfLog = "Microsoft-Windows-Diagnostics-Performance/Operational";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private readonly string _settingsFilePath;

    public BootAndDiskBenchmarkService(string? settingsFilePathOverride = null)
    {
        _settingsFilePath = string.IsNullOrWhiteSpace(settingsFilePathOverride)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FOSHEPTIC", "settings.json")
            : settingsFilePathOverride;
    }

    public BootPerformanceReport AnalyzeBootPerformance()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new BootPerformanceReport(false, null, null, null, null, [], "Boot diagnostics are only supported on Windows.");
        }

        var event100Xmls = new List<string>();
        var event101Xmls = new List<string>();

        try
        {
            var query100 = new EventLogQuery(DiagnosticsPerfLog, PathType.LogName, "*[System[(EventID=100)]]")
            {
                ReverseDirection = true
            };
            using (var reader100 = new EventLogReader(query100))
            {
                using var evt = reader100.ReadEvent();
                if (evt is not null)
                    event100Xmls.Add(evt.ToXml());
            }

            var query101 = new EventLogQuery(DiagnosticsPerfLog, PathType.LogName, "*[System[(EventID=101)]]")
            {
                ReverseDirection = true
            };
            using var reader101 = new EventLogReader(query101);
            for (var i = 0; i < 15; i++)
            {
                using var evt = reader101.ReadEvent();
                if (evt is null) break;
                event101Xmls.Add(evt.ToXml());
            }
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException or IOException)
        {
            return new BootPerformanceReport(
                Available: false,
                LastBootTimeUtc: null,
                BootDurationMs: null,
                MainPathBootTimeMs: null,
                BootPostBootTimeMs: null,
                SlowStartupApps: [],
                Summary: $"Windows Diagnostics-Performance log unavailable ({ex.Message}).");
        }

        return ParseBootEventXmls(event100Xmls, event101Xmls);
    }

    public static BootPerformanceReport ParseBootEventXmls(
        IEnumerable<string> event100Xmls,
        IEnumerable<string> event101Xmls)
    {
        ArgumentNullException.ThrowIfNull(event100Xmls);
        ArgumentNullException.ThrowIfNull(event101Xmls);

        DateTimeOffset? lastBootTime = null;
        int? bootDuration = null;
        int? mainPath = null;
        int? postBoot = null;

        foreach (var xml in event100Xmls)
        {
            if (string.IsNullOrWhiteSpace(xml)) continue;
            try
            {
                var doc = XDocument.Parse(xml);
                var dataMap = ExtractEventDataMap(doc);
                lastBootTime = ExtractTimeCreated(doc) ?? lastBootTime;
                bootDuration = TryParseInt(dataMap, "BootDuration") ?? bootDuration;
                mainPath = TryParseInt(dataMap, "MainPathBootTime") ?? mainPath;
                postBoot = TryParseInt(dataMap, "BootPostBootTime") ?? postBoot;
                if (bootDuration.HasValue)
                    break;
            }
            catch
            {
                // Skip malformed event XML.
            }
        }

        var slowApps = new List<SlowStartupAppEntry>();
        foreach (var xml in event101Xmls)
        {
            if (string.IsNullOrWhiteSpace(xml)) continue;
            try
            {
                var doc = XDocument.Parse(xml);
                var dataMap = ExtractEventDataMap(doc);
                var name = dataMap.GetValueOrDefault("Name")
                           ?? dataMap.GetValueOrDefault("FileName")
                           ?? "Unknown";
                var friendly = dataMap.GetValueOrDefault("FriendlyName");
                var degradation = TryParseInt(dataMap, "DegradationTime") ?? 0;
                var total = TryParseInt(dataMap, "TotalTime") ?? degradation;
                var recorded = ExtractTimeCreated(doc);

                slowApps.Add(new SlowStartupAppEntry(name, friendly, degradation, total, recorded));
            }
            catch
            {
                // Skip malformed event XML.
            }
        }

        var orderedSlowApps = slowApps
            .OrderByDescending(a => a.DegradationTimeMs)
            .ToList();

        if (!bootDuration.HasValue && orderedSlowApps.Count == 0)
        {
            return new BootPerformanceReport(
                Available: false,
                LastBootTimeUtc: null,
                BootDurationMs: null,
                MainPathBootTimeMs: null,
                BootPostBootTimeMs: null,
                SlowStartupApps: [],
                Summary: "No recent boot performance events (Event ID 100/101) recorded.");
        }

        var secText = bootDuration.HasValue
            ? $"{(bootDuration.Value / 1000.0).ToString("0.0", CultureInfo.InvariantCulture)}s"
            : "unknown";
        var summary = $"Last boot: {secText} (main path {mainPath ?? 0} ms, post-boot {postBoot ?? 0} ms); {orderedSlowApps.Count} slow startup item(s).";

        return new BootPerformanceReport(
            Available: true,
            LastBootTimeUtc: lastBootTime,
            BootDurationMs: bootDuration,
            MainPathBootTimeMs: mainPath,
            BootPostBootTimeMs: postBoot,
            SlowStartupApps: orderedSlowApps,
            Summary: summary);
    }

    public async Task<DiskBenchmarkResult> RunDiskSpeedBenchmarkAsync(
        string driveRoot,
        int sizeMb = 64,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        var clampedMb = Math.Clamp(sizeMb, 1, 1024);
        var targetDir = ResolveWritableBenchmarkDirectory(driveRoot);
        var tempFile = Path.Combine(targetDir, $"fosheptic-bench-{Guid.NewGuid():N}.tmp");

        var totalBytes = (long)clampedMb * 1024L * 1024L;
        const int bufferSize = 1024 * 1024; // 1 MB
        var buffer = new byte[bufferSize];
        for (var i = 0; i < buffer.Length; i++)
            buffer[i] = (byte)(i & 0xFF);

        var totalSw = Stopwatch.StartNew();
        try
        {
            progress?.Report($"Benchmarking sequential write ({clampedMb} MB) in {targetDir}...");

            var writeSw = Stopwatch.StartNew();
            await using (var writeStream = new FileStream(
                tempFile,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize,
                FileOptions.WriteThrough | FileOptions.Asynchronous))
            {
                for (var mb = 0; mb < clampedMb; mb++)
                {
                    ct.ThrowIfCancellationRequested();
                    await writeStream.WriteAsync(buffer.AsMemory(0, bufferSize), ct).ConfigureAwait(false);
                }
                await writeStream.FlushAsync(ct).ConfigureAwait(false);
            }
            writeSw.Stop();

            progress?.Report($"Benchmarking sequential read ({clampedMb} MB)...");

            var readSw = Stopwatch.StartNew();
            await using (var readStream = new FileStream(
                tempFile,
                FileMode.Open,
                FileAccess.Read,
                FileShare.None,
                bufferSize,
                FileOptions.SequentialScan | FileOptions.Asynchronous))
            {
                while (await readStream.ReadAsync(buffer.AsMemory(0, bufferSize), ct).ConfigureAwait(false) > 0)
                {
                    ct.ThrowIfCancellationRequested();
                }
            }
            readSw.Stop();
            totalSw.Stop();

            var mbDouble = (double)totalBytes / (1024.0 * 1024.0);
            var writeMBps = Math.Round(mbDouble / Math.Max(writeSw.Elapsed.TotalSeconds, 0.001), 2);
            var readMBps = Math.Round(mbDouble / Math.Max(readSw.Elapsed.TotalSeconds, 0.001), 2);
            var elapsed = Math.Round(totalSw.Elapsed.TotalSeconds, 2);

            progress?.Report($"Completed: Write {writeMBps} MB/s, Read {readMBps} MB/s.");
            return new DiskBenchmarkResult(targetDir, writeMBps, readMBps, clampedMb, elapsed, null);
        }
        catch (OperationCanceledException)
        {
            totalSw.Stop();
            return new DiskBenchmarkResult(targetDir, 0, 0, clampedMb, Math.Round(totalSw.Elapsed.TotalSeconds, 2), "Benchmark cancelled.");
        }
        catch (Exception ex)
        {
            totalSw.Stop();
            return new DiskBenchmarkResult(targetDir, 0, 0, clampedMb, Math.Round(totalSw.Elapsed.TotalSeconds, 2), ex.Message);
        }
        finally
        {
            try
            {
                if (File.Exists(tempFile))
                    File.Delete(tempFile);
            }
            catch
            {
                // Best-effort cleanup.
            }
        }
    }

    public async Task<PreFormatBackupResult> ExportPreFormatBackupAsync(string outputDir)
    {
        if (string.IsNullOrWhiteSpace(outputDir))
            return new PreFormatBackupResult(false, string.Empty, [], 0, "Output directory cannot be empty.");

        var folderName = $"Fosheptic-Backup-{DateTime.Now:yyyyMMdd-HHmm}";
        var backupFolder = Path.Combine(outputDir.Trim(), folderName);
        var exportedFiles = new List<string>();

        try
        {
            Directory.CreateDirectory(backupFolder);

            // 1. Export Fosheptic settings.json if present
            if (File.Exists(_settingsFilePath))
            {
                var destSettings = Path.Combine(backupFolder, "settings.json");
                File.Copy(_settingsFilePath, destSettings, overwrite: true);
                exportedFiles.Add(destSettings);
            }

            // 2. Installed programs list (.txt + .json)
            var programs = await Task.Run(QueryInstalledPrograms).ConfigureAwait(false);
            var programsJsonPath = Path.Combine(backupFolder, "installed-programs.json");
            await File.WriteAllTextAsync(programsJsonPath, JsonSerializer.Serialize(programs, JsonOptions)).ConfigureAwait(false);
            exportedFiles.Add(programsJsonPath);

            var programsTxtPath = Path.Combine(backupFolder, "installed-programs.txt");
            var sbProg = new StringBuilder();
            sbProg.AppendLine($"Fosheptic Pre-Format Installed Programs ({programs.Count})");
            sbProg.AppendLine($"Exported: {DateTimeOffset.Now:O}");
            sbProg.AppendLine(new string('-', 72));
            foreach (var p in programs)
            {
                sbProg.AppendLine($"{p.DisplayName} | {p.DisplayVersion ?? "-"} | {p.Publisher ?? "-"}");
            }
            await File.WriteAllTextAsync(programsTxtPath, sbProg.ToString()).ConfigureAwait(false);
            exportedFiles.Add(programsTxtPath);

            // 3. 3rd-party drivers (drivers.txt)
            var driversPath = Path.Combine(backupFolder, "drivers.txt");
            var (pnpOk, pnpOut, pnpErr) = await Task.Run(() => RunSystemTool("pnputil.exe", "/enum-drivers", 8000)).ConfigureAwait(false);
            var driversText = pnpOk && !string.IsNullOrWhiteSpace(pnpOut)
                ? pnpOut
                : $"pnputil /enum-drivers unavailable: {pnpErr}";
            await File.WriteAllTextAsync(driversPath, driversText).ConfigureAwait(false);
            exportedFiles.Add(driversPath);

            // 4. Network / DNS summary (network-summary.txt)
            var networkPath = Path.Combine(backupFolder, "network-summary.txt");
            var netSummary = await Task.Run(BuildNetworkSummaryText).ConfigureAwait(false);
            await File.WriteAllTextAsync(networkPath, netSummary).ConfigureAwait(false);
            exportedFiles.Add(networkPath);

            return new PreFormatBackupResult(
                Success: true,
                BackupFolder: backupFolder,
                ExportedFiles: exportedFiles,
                InstalledProgramCount: programs.Count,
                Summary: $"Exported {exportedFiles.Count} backup file(s) ({programs.Count} installed programs) to {backupFolder}.");
        }
        catch (Exception ex)
        {
            return new PreFormatBackupResult(false, backupFolder, exportedFiles, 0, $"Pre-format backup failed: {ex.Message}");
        }
    }

    private static string ResolveWritableBenchmarkDirectory(string driveRoot)
    {
        if (!string.IsNullOrWhiteSpace(driveRoot))
        {
            var candidate = driveRoot.Trim();
            if (Directory.Exists(candidate) && CanWriteTempFile(candidate))
                return candidate;
        }
        return Path.GetTempPath();
    }

    private static bool CanWriteTempFile(string dir)
    {
        var probe = Path.Combine(dir, $".fosheptic-probe-{Guid.NewGuid():N}.tmp");
        try
        {
            using (File.Create(probe)) { }
            File.Delete(probe);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static Dictionary<string, string> ExtractEventDataMap(XDocument doc)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var elem in doc.Descendants().Where(e => e.Name.LocalName == "Data"))
        {
            var key = elem.Attribute("Name")?.Value;
            if (!string.IsNullOrWhiteSpace(key))
                map[key] = elem.Value ?? string.Empty;
        }
        return map;
    }

    private static DateTimeOffset? ExtractTimeCreated(XDocument doc)
    {
        var raw = doc.Descendants()
            .FirstOrDefault(e => e.Name.LocalName == "TimeCreated")
            ?.Attribute("SystemTime")
            ?.Value;

        return DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dto)
            ? dto.ToUniversalTime()
            : null;
    }

    private static int? TryParseInt(Dictionary<string, string> map, string key) =>
        map.TryGetValue(key, out var raw) && int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var val)
            ? val
            : null;

    private static List<BackupInstalledProgramEntry> QueryInstalledPrograms()
    {
        var list = new List<BackupInstalledProgramEntry>();
        if (!OperatingSystem.IsWindows())
            return list;

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        ReadUninstallHive(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", list, seen);
        ReadUninstallHive(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", list, seen);
        ReadUninstallHive(Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", list, seen);

        return list.OrderBy(p => p.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void ReadUninstallHive(
        RegistryKey root,
        string subKeyPath,
        List<BackupInstalledProgramEntry> target,
        HashSet<string> seen)
    {
        try
        {
            using var baseKey = root.OpenSubKey(subKeyPath);
            if (baseKey is null) return;

            foreach (var subName in baseKey.GetSubKeyNames())
            {
                try
                {
                    using var sub = baseKey.OpenSubKey(subName);
                    var name = sub?.GetValue("DisplayName")?.ToString()?.Trim();
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    if (!seen.Add(name)) continue;

                    target.Add(new BackupInstalledProgramEntry(
                        DisplayName: name,
                        DisplayVersion: sub?.GetValue("DisplayVersion")?.ToString()?.Trim(),
                        Publisher: sub?.GetValue("Publisher")?.ToString()?.Trim(),
                        InstallDate: sub?.GetValue("InstallDate")?.ToString()?.Trim()));
                }
                catch
                {
                    // Skip unreadable registry subkey.
                }
            }
        }
        catch
        {
            // Skip inaccessible hive.
        }
    }

    private static string BuildNetworkSummaryText()
    {
        var sb = new StringBuilder();
        sb.AppendLine("Fosheptic Pre-Format Network & DNS Summary");
        sb.AppendLine($"Exported: {DateTimeOffset.Now:O}");
        sb.AppendLine(new string('-', 72));

        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback)
                    continue;

                sb.AppendLine($"Adapter: {ni.Name} ({ni.Description})");
                sb.AppendLine($"  Status: {ni.OperationalStatus} | Type: {ni.NetworkInterfaceType}");

                var props = ni.GetIPProperties();
                var addrs = props.UnicastAddresses
                    .Where(a => a.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                    .Select(a => a.Address.ToString());
                sb.AppendLine($"  IPs: {string.Join(", ", addrs)}");

                var dns = props.DnsAddresses.Select(d => d.ToString());
                sb.AppendLine($"  DNS: {string.Join(", ", dns)}");
                sb.AppendLine();
            }
        }
        catch (Exception ex)
        {
            sb.AppendLine($"Network enumeration error: {ex.Message}");
        }

        return sb.ToString();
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
