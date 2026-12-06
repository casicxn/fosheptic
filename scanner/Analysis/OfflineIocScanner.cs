using System.IO;
using System.Text;

namespace Fosheptic.Scanner.Analysis;

internal enum IocSeverity
{
    Medium = 1,
    High = 2,
    Critical = 3
}

internal sealed record IocRule(
    string Id,
    string Name,
    string Category,
    IocSeverity Severity,
    string Description,
    IReadOnlyList<string> Patterns,
    int RequiredMatches = 2);

internal sealed record IocMatch(
    string RuleId,
    string RuleName,
    string Category,
    IocSeverity Severity,
    string Description,
    IReadOnlyList<string> MatchedIndicators);

internal sealed record IocScanResult(
    string TargetPath,
    bool SkippedTrustedMicrosoftOs,
    string? TrustStatus,
    string? Signer,
    long BytesScanned,
    IReadOnlyList<IocMatch> Matches)
{
    internal bool HasDetections => Matches.Count > 0;
}

internal static class OfflineIocScanner
{
    internal const int DefaultMaxScanBytes = 8 * 1024 * 1024;

    internal static readonly IReadOnlyList<IocRule> DefaultRules =
    [
        // Stealers
        new(
            Id: "FSH-STEALER-001",
            Name: "Chromium Credential & Wallet Harvester",
            Category: "stealer",
            Severity: IocSeverity.Critical,
            Description: "Combines Chromium Local State/Login Data/encrypted_key DPAPI decryption markers typical of info-stealers.",
            Patterns: ["Local State", "Login Data", "encrypted_key", "CryptUnprotectData", "Web Data", "Cookies"],
            RequiredMatches: 3),
        new(
            Id: "FSH-STEALER-002",
            Name: "Discord Token & Webhook Exfiltration",
            Category: "stealer",
            Severity: IocSeverity.Critical,
            Description: "References Discord Local Storage token paths alongside Discord webhook exfiltration endpoints.",
            Patterns: ["discord.com/api/webhooks/", "discordapp.com/api/webhooks/", "\\discord\\Local Storage\\leveldb", "dQw4w9WgXcQ:"],
            RequiredMatches: 2),
        new(
            Id: "FSH-STEALER-003",
            Name: "Known Stealer Family Marker",
            Category: "stealer",
            Severity: IocSeverity.Critical,
            Description: "Contains build or configuration markers associated with RedLine, Lumma, Raccoon, Vidar, or StealC.",
            Patterns: ["LummaC2", "RedLine.Client", "RaccoonStealer", "StealC", "Vidar_"],
            RequiredMatches: 1),

        // RATs
        new(
            Id: "FSH-RAT-001",
            Name: "Known Commodity RAT Marker",
            Category: "rat",
            Severity: IocSeverity.Critical,
            Description: "Contains client/mutex/protocol strings associated with AsyncRAT, QuasarRAT, NjRAT, or Remcos.",
            Patterns: ["AsyncClient", "AsyncRAT", "Quasar.Client", "Remcos", "njRAT", "DcRat"],
            RequiredMatches: 1),
        new(
            Id: "FSH-RAT-002",
            Name: "Hidden Reverse Shell / Socket Loader",
            Category: "rat",
            Severity: IocSeverity.High,
            Description: "Combines hidden window execution with TCPClient/StreamReader command-shell redirection.",
            Patterns: ["System.Net.Sockets.TCPClient", "GetStream()", "RedirectStandardInput", "RedirectStandardOutput", "CreateNoWindow"],
            RequiredMatches: 3),

        // Miners
        new(
            Id: "FSH-MINER-001",
            Name: "Stratum Crypto-Miner Configuration",
            Category: "miner",
            Severity: IocSeverity.High,
            Description: "Contains Stratum mining pool URLs or XMRig/RandomX/CryptoNight miner flags.",
            Patterns: ["stratum+tcp://", "stratum+ssl://", "xmrig", "--donate-level", "cryptonight", "randomx"],
            RequiredMatches: 2),

        // Obfuscated script droppers
        new(
            Id: "FSH-DROPPER-001",
            Name: "Obfuscated PowerShell Stager",
            Category: "dropper",
            Severity: IocSeverity.High,
            Description: "Uses encoded PowerShell execution with Base64/IEX/DownloadString staging.",
            Patterns: ["-EncodedCommand", "-enc ", "FromBase64String", "Invoke-Expression", "DownloadString", "Net.WebClient"],
            RequiredMatches: 3),
        new(
            Id: "FSH-DROPPER-002",
            Name: "LOLBin Script Dropper",
            Category: "dropper",
            Severity: IocSeverity.High,
            Description: "Combines MSHTA/Certutil/WScript execution primitives commonly used by script droppers.",
            Patterns: ["ActiveXObject(\"WScript.Shell\")", "certutil -urlcache", "vbscript:Execute", "mshta.exe", "powershell -w hidden", "powershell.exe -WindowStyle Hidden"],
            RequiredMatches: 2)
    ];

    internal static IocScanResult ScanFile(string path, int maxScanBytes = DefaultMaxScanBytes)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("File path cannot be empty.", nameof(path));

        var fullPath = Path.GetFullPath(path);
        if (!File.Exists(fullPath))
            throw new FileNotFoundException("Target file was not found.", fullPath);

        var (trustStatus, signer) = FileTrust.CheckDetailed(fullPath);
        if (trustStatus == "trusted-offline" &&
            (FileTrust.IsMicrosoftSigner(signer) || FileTrust.IsWindowsSystemDirectoryPath(fullPath)))
        {
            return new IocScanResult(
                TargetPath: fullPath,
                SkippedTrustedMicrosoftOs: true,
                TrustStatus: trustStatus,
                Signer: signer,
                BytesScanned: 0,
                Matches: []);
        }

        var buffer = ReadBoundedBytes(fullPath, maxScanBytes);
        var matches = EvaluateBuffer(buffer, DefaultRules);
        return new IocScanResult(
            TargetPath: fullPath,
            SkippedTrustedMicrosoftOs: false,
            TrustStatus: trustStatus,
            Signer: signer,
            BytesScanned: buffer.Length,
            Matches: matches);
    }

    internal static IocScanResult ScanBytes(
        ReadOnlySpan<byte> data,
        string? virtualPath = null,
        IReadOnlyList<IocRule>? rulesOverride = null)
    {
        var matches = EvaluateBuffer(data, rulesOverride ?? DefaultRules);
        return new IocScanResult(
            TargetPath: virtualPath ?? "<memory>",
            SkippedTrustedMicrosoftOs: false,
            TrustStatus: null,
            Signer: null,
            BytesScanned: data.Length,
            Matches: matches);
    }

    internal static IocScanResult ScanText(
        string content,
        string? virtualPath = null,
        IReadOnlyList<IocRule>? rulesOverride = null)
    {
        if (string.IsNullOrEmpty(content))
            return new IocScanResult(virtualPath ?? "<text>", false, null, null, 0, []);

        var matches = EvaluateStrings(content, string.Empty, rulesOverride ?? DefaultRules);
        return new IocScanResult(
            TargetPath: virtualPath ?? "<text>",
            SkippedTrustedMicrosoftOs: false,
            TrustStatus: null,
            Signer: null,
            BytesScanned: Encoding.UTF8.GetByteCount(content),
            Matches: matches);
    }

    private static IReadOnlyList<IocMatch> EvaluateBuffer(
        ReadOnlySpan<byte> data,
        IReadOnlyList<IocRule> rules)
    {
        if (data.IsEmpty)
            return [];

        var latin1 = Encoding.Latin1.GetString(data);
        var utf16 = data.Length >= 2 ? Encoding.Unicode.GetString(data) : string.Empty;
        return EvaluateStrings(latin1, utf16, rules);
    }

    private static IReadOnlyList<IocMatch> EvaluateStrings(
        string primaryText,
        string secondaryWideText,
        IReadOnlyList<IocRule> rules)
    {
        var matches = new List<IocMatch>();
        foreach (var rule in rules)
        {
            var hitIndicators = new List<string>();
            foreach (var pattern in rule.Patterns)
            {
                if (primaryText.Contains(pattern, StringComparison.OrdinalIgnoreCase) ||
                    (!string.IsNullOrEmpty(secondaryWideText) &&
                     secondaryWideText.Contains(pattern, StringComparison.OrdinalIgnoreCase)))
                {
                    hitIndicators.Add(pattern);
                }
            }

            if (hitIndicators.Count >= rule.RequiredMatches)
            {
                matches.Add(new IocMatch(
                    rule.Id,
                    rule.Name,
                    rule.Category,
                    rule.Severity,
                    rule.Description,
                    hitIndicators));
            }
        }

        return matches;
    }

    private static byte[] ReadBoundedBytes(string fullPath, int maxBytes)
    {
        using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var toRead = (int)Math.Min(fs.Length, Math.Max(0, maxBytes));
        var buffer = new byte[toRead];
        var offset = 0;
        while (offset < toRead)
        {
            var read = fs.Read(buffer, offset, toRead - offset);
            if (read <= 0) break;
            offset += read;
        }
        return offset == buffer.Length ? buffer : buffer[..offset];
    }
}
