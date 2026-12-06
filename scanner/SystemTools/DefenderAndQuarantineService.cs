using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal enum DefenderScanKind
{
    Quick = 1,
    Full = 2,
    Custom = 3
}

internal sealed record DefenderCommandResult(
    bool Success,
    int ExitCode,
    string ExecutablePath,
    string StandardOutput,
    string StandardError,
    string Message);

internal sealed record DefenderExclusionEntry(
    string Category,
    string Value,
    bool IsSuspicious,
    string Reason);

internal sealed record QuarantineEntry(
    string Id,
    string OriginalPath,
    string FileName,
    string Sha256,
    long OriginalSizeBytes,
    string VaultFileName,
    string Reason,
    DateTimeOffset QuarantinedAtUtc);

internal sealed record QuarantineOperationResult(
    bool Success,
    string Message,
    QuarantineEntry? Entry = null);

internal sealed class DefenderAndQuarantineService
{
    private static readonly byte[] VaultMagic = "FSHQ1"u8.ToArray();
    private static readonly byte[] PassiveXorKey =
    [
        0x46, 0x4F, 0x53, 0x48, 0x51, 0x2D, 0x56, 0x41,
        0x55, 0x4C, 0x54, 0x2D, 0x32, 0x30, 0x32, 0x36
    ];

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private const string ExclusionsRootSubKey = @"SOFTWARE\Microsoft\Windows Defender\Exclusions";
    private static readonly string[] ExclusionCategories = ["Paths", "Extensions", "Processes", "IpAddresses"];

    private readonly string _quarantineRoot;
    private readonly string _manifestPath;
    private readonly string _exclusionsBackupDir;
    private readonly string _defenderPlatformRoot;
    private readonly object _vaultLock = new();

    internal DefenderAndQuarantineService(
        string? quarantineRoot = null,
        string? defenderPlatformRoot = null,
        string? exclusionsBackupDir = null)
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _quarantineRoot = string.IsNullOrWhiteSpace(quarantineRoot)
            ? Path.Combine(localAppData, "Fosheptic", "Quarantine")
            : Path.GetFullPath(quarantineRoot);
        _manifestPath = Path.Combine(_quarantineRoot, "manifest.json");
        _exclusionsBackupDir = string.IsNullOrWhiteSpace(exclusionsBackupDir)
            ? Path.Combine(localAppData, "Fosheptic", "Backups")
            : Path.GetFullPath(exclusionsBackupDir);
        _defenderPlatformRoot = string.IsNullOrWhiteSpace(defenderPlatformRoot)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Microsoft",
                "Windows Defender",
                "Platform")
            : Path.GetFullPath(defenderPlatformRoot);
    }

    internal string QuarantineRoot => _quarantineRoot;
    internal string ManifestPath => _manifestPath;

    /// <summary>
    /// Discovers the newest MpCmdRun.exe under %ProgramData%\Microsoft\Windows Defender\Platform\,
    /// falling back to %ProgramFiles%\Windows Defender\MpCmdRun.exe if present.
    /// </summary>
    internal string? FindMpCmdRunPath()
    {
        try
        {
            if (Directory.Exists(_defenderPlatformRoot))
            {
                var candidates = new List<(Version Ver, string ExePath)>();
                foreach (var dir in Directory.EnumerateDirectories(_defenderPlatformRoot))
                {
                    var dirName = Path.GetFileName(dir);
                    var exe = Path.Combine(dir, "MpCmdRun.exe");
                    if (!File.Exists(exe))
                        continue;

                    var verText = dirName.Split('-')[0];
                    if (!Version.TryParse(verText, out var parsed))
                        parsed = new Version(0, 0, 0, 0);

                    candidates.Add((parsed, exe));
                }

                if (candidates.Count > 0)
                {
                    return candidates
                        .OrderByDescending(static c => c.Ver)
                        .ThenByDescending(static c => c.ExePath, StringComparer.OrdinalIgnoreCase)
                        .First()
                        .ExePath;
                }
            }

            var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (!string.IsNullOrWhiteSpace(programFiles))
            {
                var legacy = Path.Combine(programFiles, "Windows Defender", "MpCmdRun.exe");
                if (File.Exists(legacy))
                    return legacy;
            }
        }
        catch
        {
            // Ignore filesystem access issues during discovery
        }

        return null;
    }

    internal ProcessStartInfo? BuildMpCmdRunScanStartInfo(DefenderScanKind scanKind, string? customTargetPath = null)
    {
        var mpCmdRun = FindMpCmdRunPath();
        if (string.IsNullOrWhiteSpace(mpCmdRun))
            return null;

        return BuildMpCmdRunScanStartInfo(mpCmdRun, scanKind, customTargetPath);
    }

    internal static ProcessStartInfo? BuildMpCmdRunScanStartInfo(
        string mpCmdRunPath,
        DefenderScanKind scanKind,
        string? customTargetPath = null)
    {
        if (string.IsNullOrWhiteSpace(mpCmdRunPath) || mpCmdRunPath.Any(char.IsControl))
            return null;

        var psi = new ProcessStartInfo
        {
            FileName = Path.GetFullPath(mpCmdRunPath),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        psi.ArgumentList.Add("-Scan");
        psi.ArgumentList.Add("-ScanType");
        psi.ArgumentList.Add(((int)scanKind).ToString());

        if (scanKind == DefenderScanKind.Custom)
        {
            if (string.IsNullOrWhiteSpace(customTargetPath) || customTargetPath.Any(char.IsControl))
                return null;

            psi.ArgumentList.Add("-File");
            psi.ArgumentList.Add(Path.GetFullPath(customTargetPath.Trim().Trim('"')));
        }

        return psi;
    }

    internal ProcessStartInfo? BuildSignatureUpdateStartInfo()
    {
        var mpCmdRun = FindMpCmdRunPath();
        if (string.IsNullOrWhiteSpace(mpCmdRun))
            return null;

        return new ProcessStartInfo
        {
            FileName = mpCmdRun,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            ArgumentList = { "-SignatureUpdate" }
        };
    }

    internal async Task<DefenderCommandResult> RunScanAsync(
        DefenderScanKind scanKind,
        string? customTargetPath = null,
        CancellationToken cancellationToken = default)
    {
        var psi = BuildMpCmdRunScanStartInfo(scanKind, customTargetPath);
        if (psi is null)
        {
            return new DefenderCommandResult(
                false,
                -1,
                string.Empty,
                string.Empty,
                string.Empty,
                scanKind == DefenderScanKind.Custom && string.IsNullOrWhiteSpace(customTargetPath)
                    ? "Custom scan requires a valid target file or directory path."
                    : "MpCmdRun.exe was not found on this system.");
        }

        return await ExecuteProcessAsync(psi, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Explicitly triggers a Windows Defender signature update via MpCmdRun.exe -SignatureUpdate.
    /// Never called automatically; only runs when explicitly invoked by the user.
    /// </summary>
    internal async Task<DefenderCommandResult> RunSignatureUpdateAsync(CancellationToken cancellationToken = default)
    {
        var psi = BuildSignatureUpdateStartInfo();
        if (psi is null)
        {
            return new DefenderCommandResult(
                false,
                -1,
                string.Empty,
                string.Empty,
                string.Empty,
                "MpCmdRun.exe was not found on this system.");
        }

        return await ExecuteProcessAsync(psi, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<DefenderCommandResult> ExecuteProcessAsync(
        ProcessStartInfo psi,
        CancellationToken cancellationToken)
    {
        try
        {
            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return new DefenderCommandResult(false, -1, psi.FileName, string.Empty, string.Empty, "Failed to start MpCmdRun.exe.");
            }

            var stdoutTask = proc.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderrTask = proc.StandardError.ReadToEndAsync(cancellationToken);
            await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);

            var stdout = await stdoutTask.ConfigureAwait(false);
            var stderr = await stderrTask.ConfigureAwait(false);
            var ok = proc.ExitCode == 0 || proc.ExitCode == 2; // 2 = threat found by MpCmdRun
            var msg = proc.ExitCode switch
            {
                0 => "Windows Defender command completed cleanly.",
                2 => "Windows Defender scan completed and detected one or more threats.",
                _ => $"MpCmdRun.exe exited with code {proc.ExitCode}."
            };

            return new DefenderCommandResult(ok, proc.ExitCode, psi.FileName, stdout, stderr, msg);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new DefenderCommandResult(false, -1, psi.FileName, string.Empty, ex.Message, $"Failed to execute MpCmdRun.exe: {ex.Message}");
        }
    }

    internal IReadOnlyList<DefenderExclusionEntry> ReadDefenderExclusions()
    {
        if (!OperatingSystem.IsWindows())
            return [];

        var results = new List<DefenderExclusionEntry>();
        foreach (var category in ExclusionCategories)
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey($@"{ExclusionsRootSubKey}\{category}");
                if (key is null)
                    continue;

                foreach (var valueName in key.GetValueNames())
                {
                    if (string.IsNullOrWhiteSpace(valueName))
                        continue;

                    results.Add(ClassifyExclusion(category, valueName));
                }
            }
            catch
            {
                // Registry read may be restricted without elevated permissions
            }
        }

        return results;
    }

    internal static DefenderExclusionEntry ClassifyExclusion(string category, string value)
    {
        var norm = value.Trim();
        var lower = norm.ToLowerInvariant().Replace('/', '\\');

        if (category.Equals("Paths", StringComparison.OrdinalIgnoreCase))
        {
            if (lower is @"c:\" or @"c:" or @"d:\" or @"*" or @"%systemdrive%\")
                return new DefenderExclusionEntry(category, norm, true, "Broad root or wildcard path exclusion disables Defender across the entire volume.");

            if (lower.Contains(@"\temp", StringComparison.Ordinal) ||
                lower.Contains(@"\tmp", StringComparison.Ordinal) ||
                lower.Contains(@"\appdata\", StringComparison.Ordinal) ||
                lower.Contains(@"\downloads", StringComparison.Ordinal) ||
                lower.Contains(@"\users\public", StringComparison.Ordinal) ||
                lower.Contains(@"\programdata\", StringComparison.Ordinal) ||
                lower.Contains(@"\$recycle.bin", StringComparison.Ordinal))
            {
                return new DefenderExclusionEntry(category, norm, true, "Exclusion targets a high-risk user/staging directory commonly abused by malware.");
            }
        }
        else if (category.Equals("Extensions", StringComparison.OrdinalIgnoreCase))
        {
            var ext = lower.TrimStart('*');
            if (ext is ".exe" or ".dll" or ".sys" or ".ps1" or ".bat" or ".cmd" or ".vbs" or ".js" or ".hta" or ".scr" or ".*")
            {
                return new DefenderExclusionEntry(category, norm, true, $"Executable or script extension exclusion ({norm}) blinds Defender to payload drops.");
            }
        }
        else if (category.Equals("Processes", StringComparison.OrdinalIgnoreCase))
        {
            var procName = Path.GetFileName(lower);
            if (procName is "powershell.exe" or "pwsh.exe" or "cmd.exe" or "wscript.exe" or "cscript.exe" or "mshta.exe" or "rundll32.exe" or "regsvr32.exe")
            {
                return new DefenderExclusionEntry(category, norm, true, $"Living-off-the-land binary exclusion ({procName}) hides script/loader execution.");
            }
        }

        return new DefenderExclusionEntry(category, norm, false, "Custom Defender exclusion.");
    }

    internal (bool Success, string Message, string? BackupPath) RemoveDefenderExclusions(
        IEnumerable<DefenderExclusionEntry> exclusionsToRemove)
    {
        var items = exclusionsToRemove?.ToList() ?? [];
        if (items.Count == 0)
            return (true, "No exclusions specified for removal.", null);

        string? backupPath = null;
        try
        {
            Directory.CreateDirectory(_exclusionsBackupDir);
            backupPath = Path.Combine(_exclusionsBackupDir, $"defender-exclusions-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.json");
            File.WriteAllText(backupPath, JsonSerializer.Serialize(items, JsonOptions));
        }
        catch (Exception ex)
        {
            return (false, $"Failed to write exclusion backup before removal: {ex.Message}", null);
        }

        if (!OperatingSystem.IsWindows())
            return (false, "Removing Windows Defender exclusions is supported on Windows only.", backupPath);

        var removed = 0;
        var errors = new List<string>();
        foreach (var item in items)
        {
            if (item.Value.Any(char.IsControl))
            {
                errors.Add($"Skipped invalid exclusion value: {item.Value}");
                continue;
            }

            var paramName = item.Category switch
            {
                "Paths" => "-ExclusionPath",
                "Extensions" => "-ExclusionExtension",
                "Processes" => "-ExclusionProcess",
                "IpAddresses" => "-ExclusionIpAddress",
                _ => null
            };

            if (paramName is null)
            {
                errors.Add($"Unsupported exclusion category: {item.Category}");
                continue;
            }

            if (TryRemoveExclusionViaMpPreference(paramName, item.Value, out var err) ||
                TryDeleteExclusionRegistryValue(item.Category, item.Value, out err))
            {
                removed++;
            }
            else if (!string.IsNullOrWhiteSpace(err))
            {
                errors.Add($"{item.Category}:{item.Value} -> {err}");
            }
        }

        if (errors.Count > 0)
        {
            return (removed > 0, $"Removed {removed}/{items.Count} exclusions. Errors: {string.Join("; ", errors)}", backupPath);
        }

        return (true, $"Removed {removed} Defender exclusion(s).", backupPath);
    }

    private static bool TryRemoveExclusionViaMpPreference(string paramName, string value, out string? error)
    {
        error = null;
        try
        {
            var powershellExe = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                "WindowsPowerShell",
                "v1.0",
                "powershell.exe");

            if (!File.Exists(powershellExe))
            {
                error = "powershell.exe not found.";
                return false;
            }

            var escaped = value.Replace("'", "''");
            var psi = new ProcessStartInfo
            {
                FileName = powershellExe,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-NonInteractive");
            psi.ArgumentList.Add("-Command");
            psi.ArgumentList.Add($"Remove-MpPreference {paramName} '{escaped}' -ErrorAction Stop");

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                error = "Failed to launch PowerShell.";
                return false;
            }

            proc.WaitForExit(10_000);
            if (proc.ExitCode == 0)
                return true;

            error = proc.StandardError.ReadToEnd().Trim();
            return false;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static bool TryDeleteExclusionRegistryValue(string category, string valueName, out string? error)
    {
        error = null;
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"{ExclusionsRootSubKey}\{category}", writable: true);
            if (key is null)
                return true;

            if (key.GetValue(valueName) is not null)
                key.DeleteValue(valueName, throwOnMissingValue: false);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    internal QuarantineOperationResult QuarantineFile(string sourcePath, string? reason = null)
    {
        if (string.IsNullOrWhiteSpace(sourcePath) || sourcePath.Any(char.IsControl))
            return new QuarantineOperationResult(false, "Invalid source file path.");

        string fullSource;
        try
        {
            fullSource = Path.GetFullPath(sourcePath.Trim().Trim('"'));
        }
        catch (Exception ex)
        {
            return new QuarantineOperationResult(false, $"Invalid path: {ex.Message}");
        }

        if (FileTrust.IsWindowsSystemDirectoryPath(fullSource))
            return new QuarantineOperationResult(false, "Protected Windows OS files cannot be quarantined.");

        var appBase = Path.GetFullPath(AppContext.BaseDirectory).TrimEnd('\\');
        if (!string.IsNullOrEmpty(appBase) &&
            fullSource.StartsWith(appBase + "\\", StringComparison.OrdinalIgnoreCase))
        {
            return new QuarantineOperationResult(false, "Fosheptic application files cannot be quarantined.");
        }

        if (!File.Exists(fullSource))
            return new QuarantineOperationResult(false, "Target file does not exist.");

        lock (_vaultLock)
        {
            try
            {
                Directory.CreateDirectory(_quarantineRoot);

                var plainBytes = File.ReadAllBytes(fullSource);
                var sha256 = Convert.ToHexString(SHA256.HashData(plainBytes)).ToLowerInvariant();
                var id = Guid.NewGuid().ToString("N");
                var vaultFileName = $"{id}.fshq";
                var vaultPath = Path.Combine(_quarantineRoot, vaultFileName);

                var encoded = EncodePassiveXor(plainBytes);
                File.WriteAllBytes(vaultPath, encoded);

                var entry = new QuarantineEntry(
                    Id: id,
                    OriginalPath: fullSource,
                    FileName: Path.GetFileName(fullSource),
                    Sha256: sha256,
                    OriginalSizeBytes: plainBytes.LongLength,
                    VaultFileName: vaultFileName,
                    Reason: string.IsNullOrWhiteSpace(reason) ? "Manual quarantine" : reason.Trim(),
                    QuarantinedAtUtc: DateTimeOffset.UtcNow);

                var entries = LoadManifestUnlocked();
                entries.Add(entry);
                SaveManifestUnlocked(entries);

                File.Delete(fullSource);
                return new QuarantineOperationResult(true, $"Quarantined {entry.FileName} to vault.", entry);
            }
            catch (Exception ex)
            {
                return new QuarantineOperationResult(false, $"Quarantine failed: {ex.Message}");
            }
        }
    }

    internal QuarantineOperationResult RestoreFile(string entryId, bool overwrite = false)
    {
        if (string.IsNullOrWhiteSpace(entryId))
            return new QuarantineOperationResult(false, "Quarantine entry ID is required.");

        lock (_vaultLock)
        {
            var entries = LoadManifestUnlocked();
            var entry = entries.FirstOrDefault(e => e.Id.Equals(entryId.Trim(), StringComparison.OrdinalIgnoreCase));
            if (entry is null)
                return new QuarantineOperationResult(false, "Quarantine entry not found in manifest.");

            var vaultPath = Path.Combine(_quarantineRoot, entry.VaultFileName);
            if (!File.Exists(vaultPath))
                return new QuarantineOperationResult(false, "Quarantined vault payload file is missing.");

            if (File.Exists(entry.OriginalPath) && !overwrite)
                return new QuarantineOperationResult(false, "A file already exists at the original path.", entry);

            try
            {
                var encoded = File.ReadAllBytes(vaultPath);
                if (!TryDecodePassiveXor(encoded, out var plainBytes))
                    return new QuarantineOperationResult(false, "Vault payload header is corrupted or invalid.", entry);

                var actualSha = Convert.ToHexString(SHA256.HashData(plainBytes)).ToLowerInvariant();
                if (!actualSha.Equals(entry.Sha256, StringComparison.OrdinalIgnoreCase))
                    return new QuarantineOperationResult(false, "Vault payload SHA-256 integrity check failed.", entry);

                var parentDir = Path.GetDirectoryName(entry.OriginalPath);
                if (!string.IsNullOrEmpty(parentDir))
                    Directory.CreateDirectory(parentDir);

                File.WriteAllBytes(entry.OriginalPath, plainBytes);
                File.Delete(vaultPath);

                entries.Remove(entry);
                SaveManifestUnlocked(entries);

                return new QuarantineOperationResult(true, $"Restored {entry.FileName} to {entry.OriginalPath}.", entry);
            }
            catch (Exception ex)
            {
                return new QuarantineOperationResult(false, $"Restore failed: {ex.Message}", entry);
            }
        }
    }

    internal QuarantineOperationResult DeleteQuarantined(string entryId)
    {
        if (string.IsNullOrWhiteSpace(entryId))
            return new QuarantineOperationResult(false, "Quarantine entry ID is required.");

        lock (_vaultLock)
        {
            var entries = LoadManifestUnlocked();
            var entry = entries.FirstOrDefault(e => e.Id.Equals(entryId.Trim(), StringComparison.OrdinalIgnoreCase));
            if (entry is null)
                return new QuarantineOperationResult(false, "Quarantine entry not found in manifest.");

            try
            {
                var vaultPath = Path.Combine(_quarantineRoot, entry.VaultFileName);
                if (File.Exists(vaultPath))
                    File.Delete(vaultPath);

                entries.Remove(entry);
                SaveManifestUnlocked(entries);

                return new QuarantineOperationResult(true, $"Permanently deleted {entry.FileName} from quarantine.", entry);
            }
            catch (Exception ex)
            {
                return new QuarantineOperationResult(false, $"Delete failed: {ex.Message}", entry);
            }
        }
    }

    internal IReadOnlyList<QuarantineEntry> ListQuarantined()
    {
        lock (_vaultLock)
        {
            return LoadManifestUnlocked()
                .OrderByDescending(static e => e.QuarantinedAtUtc)
                .ToList();
        }
    }

    private List<QuarantineEntry> LoadManifestUnlocked()
    {
        if (!File.Exists(_manifestPath))
            return [];

        try
        {
            var json = File.ReadAllText(_manifestPath);
            return JsonSerializer.Deserialize<List<QuarantineEntry>>(json, JsonOptions) ?? [];
        }
        catch
        {
            return [];
        }
    }

    private void SaveManifestUnlocked(List<QuarantineEntry> entries)
    {
        Directory.CreateDirectory(_quarantineRoot);
        var json = JsonSerializer.Serialize(entries, JsonOptions);
        File.WriteAllText(_manifestPath, json);
    }

    private static byte[] EncodePassiveXor(ReadOnlySpan<byte> plainBytes)
    {
        var output = new byte[VaultMagic.Length + plainBytes.Length];
        VaultMagic.CopyTo(output, 0);
        for (var i = 0; i < plainBytes.Length; i++)
        {
            output[VaultMagic.Length + i] = (byte)(plainBytes[i] ^ PassiveXorKey[i % PassiveXorKey.Length]);
        }
        return output;
    }

    private static bool TryDecodePassiveXor(ReadOnlySpan<byte> encoded, out byte[] plainBytes)
    {
        plainBytes = [];
        if (encoded.Length < VaultMagic.Length || !encoded[..VaultMagic.Length].SequenceEqual(VaultMagic))
            return false;

        var payloadLen = encoded.Length - VaultMagic.Length;
        plainBytes = new byte[payloadLen];
        for (var i = 0; i < payloadLen; i++)
        {
            plainBytes[i] = (byte)(encoded[VaultMagic.Length + i] ^ PassiveXorKey[i % PassiveXorKey.Length]);
        }
        return true;
    }
}
