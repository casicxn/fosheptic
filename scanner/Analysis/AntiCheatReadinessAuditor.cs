using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Win32;

namespace Fosheptic.Scanner.Analysis;

public sealed record BcdEditStatus(
    bool ParsedSuccessfully,
    bool TestSigningEnabled,
    bool NoIntegrityChecksEnabled,
    bool DebugEnabled,
    string RawTestSigningValue,
    string RawNoIntegrityChecksValue,
    string RawDebugValue,
    string? ErrorMessage);

public sealed record BcdEditBackupRecord(
    DateTimeOffset SavedAt,
    string? TestSigningPrevious,
    string? NoIntegrityChecksPrevious,
    string? DebugPrevious);

public sealed record BcdEditRestoreResult(
    bool Success,
    bool RebootRequired,
    string Message,
    string? BackupPath);

public sealed record RootCertificateAuditEntry(
    string StoreLocation,
    string Subject,
    string Issuer,
    string Thumbprint,
    DateTimeOffset NotBefore,
    DateTimeOffset NotAfter,
    bool IsStandardTrustedCa,
    string Reason);

public sealed record AntiCheatSystemSnapshot(
    BcdEditStatus BcdEdit,
    bool SecureBootEnabled,
    string SecureBootDetail,
    bool Tpm20Ready,
    string TpmDetail,
    bool VbsRunning,
    bool HvciRunning,
    string VbsHvciDetail,
    bool KernelDmaProtectionEnabled,
    string KernelDmaDetail,
    IReadOnlyList<RootCertificateAuditEntry> SuspiciousRootCertificates,
    int TotalRootCertificatesAudited);

public sealed record AntiCheatCheckItem(
    string Id,
    string Title,
    string Status,
    bool IsRequired,
    string Detail,
    string? RemediationHint);

public sealed record AntiCheatTargetChecklist(
    string TargetName,
    bool IsReady,
    int Score,
    string Summary,
    IReadOnlyList<AntiCheatCheckItem> Checks);

public sealed record AntiCheatReadinessReport(
    DateTimeOffset GeneratedAt,
    int OverallScore,
    AntiCheatSystemSnapshot Snapshot,
    IReadOnlyList<AntiCheatTargetChecklist> Checklists);

public interface IAntiCheatEnvironment
{
    (bool Success, string StdOut, string StdErr) RunBcdEdit(IReadOnlyList<string> args);
    (bool Exists, object? Value) ReadLocalMachineRegistry(string subKey, string valueName);
    (bool Tpm20Ready, string Detail) QueryTpm20();
    (bool VbsRunning, bool HvciRunning, bool KernelDmaEnabled, string VbsHvciDetail, string KernelDmaDetail) QueryDeviceGuardAndDma();
    (IReadOnlyList<RootCertificateAuditEntry> Suspicious, int TotalAudited) AuditRootCertificates();
}

internal sealed partial class WindowsAntiCheatEnvironment : IAntiCheatEnvironment
{
    public (bool Success, string StdOut, string StdErr) RunBcdEdit(IReadOnlyList<string> args)
    {
        if (!OperatingSystem.IsWindows())
            return (false, string.Empty, "Not running on Windows.");

        try
        {
            var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (string.IsNullOrWhiteSpace(winDir)) winDir = @"C:\Windows";
            var bcdeditPath = Path.Combine(winDir, "System32", "bcdedit.exe");
            if (!File.Exists(bcdeditPath))
                bcdeditPath = "bcdedit.exe";

            var psi = new ProcessStartInfo
            {
                FileName = bcdeditPath,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            foreach (var arg in args)
                psi.ArgumentList.Add(arg);

            using var proc = Process.Start(psi);
            if (proc is null)
                return (false, string.Empty, "Failed to start bcdedit.exe.");

            var stdout = proc.StandardOutput.ReadToEnd();
            var stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(6000);
            return (proc.ExitCode == 0, stdout, stderr);
        }
        catch (Exception ex)
        {
            return (false, string.Empty, ex.Message);
        }
    }

    public (bool Exists, object? Value) ReadLocalMachineRegistry(string subKey, string valueName)
    {
        if (!OperatingSystem.IsWindows()) return (false, null);
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(subKey, writable: false);
            if (key is null) return (false, null);
            var val = key.GetValue(valueName);
            return (val is not null, val);
        }
        catch
        {
            return (false, null);
        }
    }

    public (bool Tpm20Ready, string Detail) QueryTpm20()
    {
        if (!OperatingSystem.IsWindows())
            return (false, "Not running on Windows.");

        // 1. Primary: Tbsi_GetDeviceInfo (works without admin elevation on Win10/11)
        try
        {
            var info = new TpmDeviceInfo { StructVersion = 1 };
            var hr = Tbsi_GetDeviceInfo((uint)Marshal.SizeOf<TpmDeviceInfo>(), ref info);
            if (hr == 0)
            {
                var is20 = info.TpmVersion == 2;
                return (is20, is20
                    ? $"TPM 2.0 detected via TBS (InterfaceType={info.TpmInterfaceType})."
                    : $"TPM version {info.TpmVersion} detected via TBS (TPM 2.0 required).");
            }
        }
        catch
        {
            // Fall through to WMI / Registry
        }

        // 2. Fallback: WMI Win32_Tpm
        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher(
                @"\\.\root\cimv2\Security\MicrosoftTpm",
                "SELECT IsActivated_InitialValue, IsEnabled_InitialValue, SpecVersion FROM Win32_Tpm");
            foreach (var obj in searcher.Get())
            {
                var spec = obj["SpecVersion"]?.ToString() ?? string.Empty;
                var enabled = obj["IsEnabled_InitialValue"] as bool? ?? false;
                var activated = obj["IsActivated_InitialValue"] as bool? ?? false;
                var is20 = spec.StartsWith("2.0", StringComparison.OrdinalIgnoreCase) ||
                           spec.Contains("2.0", StringComparison.OrdinalIgnoreCase);
                if (is20 && enabled && activated)
                    return (true, $"TPM 2.0 active (SpecVersion={spec}).");
                return (false, $"TPM found (SpecVersion={spec}, Enabled={enabled}, Activated={activated}).");
            }
        }
        catch
        {
            // Ignore WMI access denied on non-elevated runs
        }

        return (false, "TPM 2.0 not detected or access denied.");
    }

    public (bool VbsRunning, bool HvciRunning, bool KernelDmaEnabled, string VbsHvciDetail, string KernelDmaDetail) QueryDeviceGuardAndDma()
    {
        var vbsRunning = false;
        var hvciRunning = false;
        var dmaEnabled = false;
        var vbsDetail = "VBS/HVCI disabled.";
        var dmaDetail = "Kernel DMA Protection status unavailable.";

        if (!OperatingSystem.IsWindows())
            return (false, false, false, vbsDetail, dmaDetail);

        // Check WMI Win32_DeviceGuard
        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher(
                @"\\.\root\Microsoft\Windows\DeviceGuard",
                "SELECT VirtualizationBasedSecurityStatus, SecurityServicesRunning, AvailableSecurityProperties FROM Win32_DeviceGuard");
            foreach (var obj in searcher.Get())
            {
                var vbsStatus = Convert.ToInt32(obj["VirtualizationBasedSecurityStatus"] ?? 0);
                vbsRunning = vbsStatus == 2;

                if (obj["SecurityServicesRunning"] is uint[] running)
                {
                    hvciRunning = running.Contains(2u);
                }

                if (obj["AvailableSecurityProperties"] is uint[] avail && avail.Contains(7u))
                {
                    dmaEnabled = true;
                    dmaDetail = "Kernel DMA Protection supported/active (DeviceGuard property 7).";
                }

                vbsDetail = $"VBS Status={vbsStatus} (2=Running), HVCI={(hvciRunning ? "Running" : "Off")}.";
                break;
            }
        }
        catch
        {
            // Fall back to registry
        }

        if (!vbsRunning)
        {
            var (exists, val) = ReadLocalMachineRegistry(
                @"SYSTEM\CurrentControlSet\Control\DeviceGuard",
                "EnableVirtualizationBasedSecurity");
            if (exists && Convert.ToInt32(val) == 1)
                vbsDetail = "VBS configured in registry (EnableVirtualizationBasedSecurity=1), runtime status unverified.";
        }

        if (!hvciRunning)
        {
            var (exists, val) = ReadLocalMachineRegistry(
                @"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
                "Enabled");
            if (exists && Convert.ToInt32(val) == 1)
                vbsDetail += " HVCI configured in registry (Enabled=1).";
        }

        // Check Kernel DMA Protection policy/state in registry
        var (dmaPolicyExists, dmaPolicyVal) = ReadLocalMachineRegistry(
            @"SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection",
            "DeviceEnumerationPolicy");
        if (dmaPolicyExists && Convert.ToInt32(dmaPolicyVal) is 0 or 1)
        {
            dmaEnabled = true;
            dmaDetail = $"Kernel DMA Protection policy active (DeviceEnumerationPolicy={dmaPolicyVal}).";
        }
        else if (!dmaEnabled)
        {
            var (allowedExists, _) = ReadLocalMachineRegistry(
                @"SYSTEM\CurrentControlSet\Control\DmaSecurity",
                "AllowedBuses");
            if (allowedExists)
            {
                dmaEnabled = true;
                dmaDetail = "Kernel DMA Protection AllowedBuses registry key present.";
            }
        }

        return (vbsRunning, hvciRunning, dmaEnabled, vbsDetail, dmaDetail);
    }

    public (IReadOnlyList<RootCertificateAuditEntry> Suspicious, int TotalAudited) AuditRootCertificates()
    {
        var suspicious = new List<RootCertificateAuditEntry>();
        var total = 0;

        foreach (var location in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        {
            try
            {
                using var store = new X509Store(StoreName.Root, location);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                foreach (var cert in store.Certificates)
                {
                    total++;
                    var isStandard = AntiCheatReadinessAuditor.IsStandardRootCertificate(cert.Subject, cert.Issuer);
                    var isUserRoot = location == StoreLocation.CurrentUser;
                    if (!isStandard || (isUserRoot && !AntiCheatReadinessAuditor.IsMicrosoftSubject(cert.Subject)))
                    {
                        var reason = isUserRoot
                            ? "Non-standard or user-installed Root certificate in CurrentUser\\Root."
                            : "Non-standard Root CA certificate in LocalMachine\\Root.";
                        suspicious.Add(new RootCertificateAuditEntry(
                            location.ToString(),
                            cert.Subject,
                            cert.Issuer,
                            cert.Thumbprint,
                            new DateTimeOffset(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero),
                            new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero),
                            isStandard,
                            reason));
                    }
                }
            }
            catch
            {
                // Skip inaccessible store
            }
        }

        return (suspicious, total);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TpmDeviceInfo
    {
        public uint StructVersion;
        public uint TpmVersion;
        public uint TpmInterfaceType;
        public uint TpmImpRevision;
    }

    [DllImport("tbs.dll", SetLastError = false)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint Tbsi_GetDeviceInfo(uint size, ref TpmDeviceInfo info);
}

public static class AntiCheatReadinessAuditor
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private static readonly string[] KnownTrustedRootCaTokens =
    [
        "Microsoft", "DigiCert", "GlobalSign", "VeriSign", "Thawte", "GeoTrust",
        "Symantec", "Entrust", "Sectigo", "COMODO", "Go Daddy", "GoDaddy",
        "Starfield", "Baltimore", "USERTrust", "AAA Certificate Services",
        "ISRG Root", "Let's Encrypt", "Google Trust Services", "Amazon Root",
        "Apple Root", "Cloudflare", "QuoVadis", "SwissSign", "Buypass", "Certum",
        "Actalis", "IdenTrust", "Trustwave", "AffirmTrust", "eMudhra",
        "T-Systems", "D-Trust", "Telia", "HARICA", "SSL.com", "SecureTrust",
        "Network Solutions", "DST Root", "GTE CyberTrust", "AddTrust", "UTN-USERFirst",
        "Hotspot 2.0", "Autoridad de Certificacion", "ACCV", "ANF", "Camerfirma",
        "Chunghwa", "E-Tugra", "GDCA", "Global Chambersign", "Hongkong Post",
        "Izenpe", "IZENPE", "Microsec", "NetLock", "OISTE", "SECOM",
        "TWCA", "TÜRKTRUST", "TURKTRUST", "Kamu SM", "E-GUVEN"
    ];

    private static readonly string[] SuspiciousRootTokens =
    [
        "fiddler", "charles", "mitmproxy", "burp", "testroot", "test root",
        "cheat", "spoofer", "self-signed", "localhost", "dev-cert", "kmdf"
    ];

    public static string DefaultBcdBackupPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "FOSHEPTIC",
        "anticheat-bcdedit-backup.json");

    public static AntiCheatReadinessReport RunFullAudit(IAntiCheatEnvironment? env = null)
    {
        env ??= new WindowsAntiCheatEnvironment();

        var bcdRes = env.RunBcdEdit(["/enum", "{current}"]);
        var bcdStatus = bcdRes.Success
            ? ParseBcdEditEnumOutput(bcdRes.StdOut)
            : new BcdEditStatus(
                false, false, false, false,
                "unknown", "unknown", "unknown",
                string.IsNullOrWhiteSpace(bcdRes.StdErr) ? "bcdedit failed (admin rights may be required)." : bcdRes.StdErr.Trim());

        var (sbExists, sbVal) = env.ReadLocalMachineRegistry(
            @"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
            "UEFISecureBootEnabled");
        var secureBootEnabled = sbExists && int.TryParse(sbVal?.ToString(), out var sbInt) && sbInt == 1;
        var secureBootDetail = sbExists
            ? (secureBootEnabled ? "UEFI Secure Boot is enabled." : "UEFI Secure Boot is disabled (UEFISecureBootEnabled=0).")
            : "UEFI Secure Boot registry state not found (Legacy BIOS or unsupported firmware).";

        var (tpmReady, tpmDetail) = env.QueryTpm20();
        var (vbsRunning, hvciRunning, dmaEnabled, vbsHvciDetail, dmaDetail) = env.QueryDeviceGuardAndDma();
        var (suspiciousRoots, totalRoots) = env.AuditRootCertificates();

        var snapshot = new AntiCheatSystemSnapshot(
            bcdStatus,
            secureBootEnabled,
            secureBootDetail,
            tpmReady,
            tpmDetail,
            vbsRunning,
            hvciRunning,
            vbsHvciDetail,
            dmaEnabled,
            dmaDetail,
            suspiciousRoots,
            totalRoots);

        return EvaluateReadiness(snapshot);
    }

    public static BcdEditStatus ParseBcdEditEnumOutput(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return new BcdEditStatus(
                false, false, false, false,
                "missing", "missing", "missing",
                "Empty bcdedit output.");
        }

        string? testSigningRaw = null;
        string? noIntegrityRaw = null;
        string? debugRaw = null;
        var sawAnyBootKey = false;

        using var reader = new StringReader(output);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0) continue;

            var parts = trimmed.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;

            var key = parts[0].Trim();
            var val = parts[1].Trim();

            if (key.Equals("identifier", StringComparison.OrdinalIgnoreCase) ||
                key.Equals("device", StringComparison.OrdinalIgnoreCase) ||
                key.Equals("path", StringComparison.OrdinalIgnoreCase))
            {
                sawAnyBootKey = true;
            }
            else if (key.Equals("testsigning", StringComparison.OrdinalIgnoreCase))
            {
                testSigningRaw = val;
                sawAnyBootKey = true;
            }
            else if (key.Equals("nointegritychecks", StringComparison.OrdinalIgnoreCase))
            {
                noIntegrityRaw = val;
                sawAnyBootKey = true;
            }
            else if (key.Equals("debug", StringComparison.OrdinalIgnoreCase))
            {
                debugRaw = val;
                sawAnyBootKey = true;
            }
        }

        if (!sawAnyBootKey)
        {
            return new BcdEditStatus(
                false, false, false, false,
                "unknown", "unknown", "unknown",
                "Unrecognized bcdedit output format.");
        }

        return new BcdEditStatus(
            true,
            IsBcdFlagEnabled(testSigningRaw),
            IsBcdFlagEnabled(noIntegrityRaw),
            IsBcdFlagEnabled(debugRaw),
            testSigningRaw ?? "No",
            noIntegrityRaw ?? "No",
            debugRaw ?? "No",
            null);
    }

    public static BcdEditRestoreResult RestoreSafeBootConfig(
        IAntiCheatEnvironment? env = null,
        string? backupPath = null)
    {
        env ??= new WindowsAntiCheatEnvironment();
        var targetBackupPath = string.IsNullOrWhiteSpace(backupPath) ? DefaultBcdBackupPath : backupPath;

        var currentRes = env.RunBcdEdit(["/enum", "{current}"]);
        if (!currentRes.Success)
        {
            return new BcdEditRestoreResult(
                false,
                false,
                string.IsNullOrWhiteSpace(currentRes.StdErr)
                    ? "Failed to read current BCD configuration (Administrator privileges required)."
                    : currentRes.StdErr.Trim(),
                null);
        }

        var parsed = ParseBcdEditEnumOutput(currentRes.StdOut);
        if (!parsed.TestSigningEnabled && !parsed.NoIntegrityChecksEnabled && !parsed.DebugEnabled)
        {
            return new BcdEditRestoreResult(
                true,
                false,
                "Boot configuration is already anti-cheat safe (testsigning, nointegritychecks, and debug are all off).",
                null);
        }

        try
        {
            var dir = Path.GetDirectoryName(targetBackupPath);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);

            var backup = new BcdEditBackupRecord(
                DateTimeOffset.UtcNow,
                parsed.RawTestSigningValue,
                parsed.RawNoIntegrityChecksValue,
                parsed.RawDebugValue);

            File.WriteAllText(targetBackupPath, JsonSerializer.Serialize(backup, JsonOptions));
        }
        catch (Exception ex)
        {
            return new BcdEditRestoreResult(false, false, $"Failed to write BCD JSON backup: {ex.Message}", null);
        }

        var errors = new List<string>();
        if (parsed.TestSigningEnabled)
        {
            var r = env.RunBcdEdit(["/set", "{current}", "testsigning", "off"]);
            if (!r.Success) errors.Add($"testsigning: {r.StdErr}".Trim());
        }
        if (parsed.NoIntegrityChecksEnabled)
        {
            var r = env.RunBcdEdit(["/set", "{current}", "nointegritychecks", "off"]);
            if (!r.Success) errors.Add($"nointegritychecks: {r.StdErr}".Trim());
        }
        if (parsed.DebugEnabled)
        {
            var r = env.RunBcdEdit(["/set", "{current}", "debug", "off"]);
            if (!r.Success) errors.Add($"debug: {r.StdErr}".Trim());
        }

        if (errors.Count > 0)
        {
            return new BcdEditRestoreResult(
                false,
                false,
                $"Partial failure restoring BCD flags: {string.Join("; ", errors)}",
                targetBackupPath);
        }

        return new BcdEditRestoreResult(
            true,
            true,
            "Restored testsigning/nointegritychecks/debug to OFF. Reboot required for changes to take effect.",
            targetBackupPath);
    }

    public static BcdEditRestoreResult RestoreBcdEditFromBackup(
        IAntiCheatEnvironment? env = null,
        string? backupPath = null)
    {
        env ??= new WindowsAntiCheatEnvironment();
        var targetBackupPath = string.IsNullOrWhiteSpace(backupPath) ? DefaultBcdBackupPath : backupPath;

        if (!File.Exists(targetBackupPath))
            return new BcdEditRestoreResult(false, false, "No BCD backup file found.", targetBackupPath);

        BcdEditBackupRecord? backup;
        try
        {
            backup = JsonSerializer.Deserialize<BcdEditBackupRecord>(File.ReadAllText(targetBackupPath), JsonOptions);
        }
        catch (Exception ex)
        {
            return new BcdEditRestoreResult(false, false, $"Failed to read BCD backup: {ex.Message}", targetBackupPath);
        }

        if (backup is null)
            return new BcdEditRestoreResult(false, false, "BCD backup file was empty or invalid.", targetBackupPath);

        var errors = new List<string>();
        RestoreSingleFlag(env, "testsigning", backup.TestSigningPrevious, errors);
        RestoreSingleFlag(env, "nointegritychecks", backup.NoIntegrityChecksPrevious, errors);
        RestoreSingleFlag(env, "debug", backup.DebugPrevious, errors);

        if (errors.Count > 0)
            return new BcdEditRestoreResult(false, false, $"Failed to restore BCD backup: {string.Join("; ", errors)}", targetBackupPath);

        return new BcdEditRestoreResult(true, true, "BCD configuration restored from JSON backup. Reboot required.", targetBackupPath);
    }

    public static bool IsMicrosoftSubject(string? subject)
    {
        if (string.IsNullOrWhiteSpace(subject)) return false;
        return subject.Contains("Microsoft", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsStandardRootCertificate(string? subject, string? issuer)
    {
        if (string.IsNullOrWhiteSpace(subject)) return false;

        foreach (var bad in SuspiciousRootTokens)
        {
            if (subject.Contains(bad, StringComparison.OrdinalIgnoreCase) ||
                (!string.IsNullOrWhiteSpace(issuer) && issuer.Contains(bad, StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }
        }

        foreach (var token in KnownTrustedRootCaTokens)
        {
            if (subject.Contains(token, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    public static AntiCheatReadinessReport EvaluateReadiness(AntiCheatSystemSnapshot snapshot)
    {
        var vanguard = BuildChecklist(
            "Vanguard",
            snapshot,
            requireSecureBoot: true,
            requireTpm20: true,
            requireHvci: true,
            requireDma: false);

        var faceit = BuildChecklist(
            "FACEIT",
            snapshot,
            requireSecureBoot: true,
            requireTpm20: true,
            requireHvci: true,
            requireDma: false);

        var eac = BuildChecklist(
            "EAC",
            snapshot,
            requireSecureBoot: false,
            requireTpm20: false,
            requireHvci: false,
            requireDma: false);

        var battleye = BuildChecklist(
            "BattlEye",
            snapshot,
            requireSecureBoot: false,
            requireTpm20: false,
            requireHvci: false,
            requireDma: false);

        var lists = new[] { vanguard, faceit, eac, battleye };
        var overall = (int)Math.Round(lists.Average(c => c.Score));

        return new AntiCheatReadinessReport(
            DateTimeOffset.UtcNow,
            overall,
            snapshot,
            lists);
    }

    private static AntiCheatTargetChecklist BuildChecklist(
        string targetName,
        AntiCheatSystemSnapshot s,
        bool requireSecureBoot,
        bool requireTpm20,
        bool requireHvci,
        bool requireDma)
    {
        var checks = new List<AntiCheatCheckItem>
        {
            new(
                "bcd-testsigning",
                "Test Signing Disabled",
                s.BcdEdit.ParsedSuccessfully
                    ? (s.BcdEdit.TestSigningEnabled ? "Fail" : "Pass")
                    : "Warn",
                IsRequired: true,
                s.BcdEdit.ParsedSuccessfully
                    ? (s.BcdEdit.TestSigningEnabled ? "testsigning is ON." : "testsigning is OFF.")
                    : (s.BcdEdit.ErrorMessage ?? "Could not query bcdedit."),
                s.BcdEdit.TestSigningEnabled ? "Run 1-click safe BCD restore (bcdedit /set {current} testsigning off) and reboot." : null),

            new(
                "bcd-nointegritychecks",
                "Driver Signature Integrity Enforced",
                s.BcdEdit.ParsedSuccessfully
                    ? (s.BcdEdit.NoIntegrityChecksEnabled ? "Fail" : "Pass")
                    : "Warn",
                IsRequired: true,
                s.BcdEdit.ParsedSuccessfully
                    ? (s.BcdEdit.NoIntegrityChecksEnabled ? "nointegritychecks is ON." : "nointegritychecks is OFF.")
                    : (s.BcdEdit.ErrorMessage ?? "Could not query bcdedit."),
                s.BcdEdit.NoIntegrityChecksEnabled ? "Run 1-click safe BCD restore (bcdedit /set {current} nointegritychecks off) and reboot." : null),

            new(
                "bcd-debug",
                "Kernel Debugging Disabled",
                s.BcdEdit.ParsedSuccessfully
                    ? (s.BcdEdit.DebugEnabled ? "Fail" : "Pass")
                    : "Warn",
                IsRequired: true,
                s.BcdEdit.ParsedSuccessfully
                    ? (s.BcdEdit.DebugEnabled ? "Kernel debug is ON." : "Kernel debug is OFF.")
                    : (s.BcdEdit.ErrorMessage ?? "Could not query bcdedit."),
                s.BcdEdit.DebugEnabled ? "Run 1-click safe BCD restore (bcdedit /set {current} debug off) and reboot." : null),

            new(
                "secure-boot",
                "UEFI Secure Boot",
                s.SecureBootEnabled ? "Pass" : (requireSecureBoot ? "Fail" : "Warn"),
                IsRequired: requireSecureBoot,
                s.SecureBootDetail,
                s.SecureBootEnabled ? null : "Enable Secure Boot in UEFI/BIOS firmware settings."),

            new(
                "tpm-20",
                "TPM 2.0",
                s.Tpm20Ready ? "Pass" : (requireTpm20 ? "Fail" : "Warn"),
                IsRequired: requireTpm20,
                s.TpmDetail,
                s.Tpm20Ready ? null : "Enable fTPM / PTT / discrete TPM 2.0 in UEFI/BIOS."),

            new(
                "hvci-vbs",
                "Memory Integrity (HVCI / VBS)",
                s.HvciRunning ? "Pass" : (requireHvci ? "Fail" : "Warn"),
                IsRequired: requireHvci,
                s.VbsHvciDetail,
                s.HvciRunning ? null : "Enable Core Isolation -> Memory Integrity in Windows Security."),

            new(
                "kernel-dma",
                "Kernel DMA Protection",
                s.KernelDmaProtectionEnabled ? "Pass" : (requireDma ? "Fail" : "Warn"),
                IsRequired: requireDma,
                s.KernelDmaDetail,
                s.KernelDmaProtectionEnabled ? null : "Enable IOMMU / VT-d / Kernel DMA Protection in UEFI if supported."),

            new(
                "root-certs",
                "Root Certificate Store Integrity",
                s.SuspiciousRootCertificates.Count == 0 ? "Pass" : "Fail",
                IsRequired: true,
                s.SuspiciousRootCertificates.Count == 0
                    ? $"All {s.TotalRootCertificatesAudited} audited Root certificates match standard CAs."
                    : $"{s.SuspiciousRootCertificates.Count} non-standard Root certificate(s) detected.",
                s.SuspiciousRootCertificates.Count == 0
                    ? null
                    : "Review and remove unauthorized non-standard Root certificates from certmgr.msc / certlm.msc.")
        };

        var score = 100;
        foreach (var item in checks)
        {
            if (item.Status == "Fail")
                score -= item.IsRequired ? 22 : 10;
            else if (item.Status == "Warn")
                score -= item.IsRequired ? 10 : 5;
        }
        score = Math.Clamp(score, 0, 100);

        var isReady = checks.All(c => !c.IsRequired || c.Status == "Pass");
        var failCount = checks.Count(c => c.Status == "Fail");
        var warnCount = checks.Count(c => c.Status == "Warn");

        var summary = isReady
            ? $"{targetName} ready (score {score}/100)."
            : $"{targetName} not ready: {failCount} failed, {warnCount} warning(s) (score {score}/100).";

        return new AntiCheatTargetChecklist(targetName, isReady, score, summary, checks);
    }

    private static bool IsBcdFlagEnabled(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        var v = value.Trim();
        return v.Equals("Yes", StringComparison.OrdinalIgnoreCase) ||
               v.Equals("On", StringComparison.OrdinalIgnoreCase) ||
               v.Equals("True", StringComparison.OrdinalIgnoreCase) ||
               v.Equals("1", StringComparison.OrdinalIgnoreCase);
    }

    private static void RestoreSingleFlag(
        IAntiCheatEnvironment env,
        string flagName,
        string? previousValue,
        List<string> errors)
    {
        var targetState = IsBcdFlagEnabled(previousValue) ? "on" : "off";
        var res = env.RunBcdEdit(["/set", "{current}", flagName, targetState]);
        if (!res.Success)
            errors.Add($"{flagName}: {res.StdErr}".Trim());
    }
}
