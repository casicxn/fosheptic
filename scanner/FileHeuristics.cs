using System.Buffers.Binary;
using System.Globalization;
using System.IO;
using System.Text;

namespace Fosheptic.Scanner;

internal sealed record BinaryHeuristicResult(
    bool IsHeuristicMatch,
    bool IsPackedHighEntropy,
    double MaxSectionEntropy,
    string[] MatchedRules,
    string? PackerSection,
    string SafeRuleSummary);

internal static class FileHeuristics
{
    internal const long DefaultInspectBytesPerFile = 4L * 1024 * 1024;
    internal const long DefaultTotalInspectBudget = 48L * 1024 * 1024;

    private static readonly string[] PackerSections =
    [
        ".vmp0", ".vmp1", ".vmp2", ".themida", ".winlice", ".enigma",
        "UPX0", "UPX1", ".aspack", ".mpress", ".petite", ".nsp0",
        ".obsidium", ".oreans", ".packed", ".cypher"
    ];

    private static readonly string[] TierASignatures =
    [
        "eulencheats", "eulen.cc", "redengine", "skript.gg", "susano.gg",
        "gosth.gg", "machocheats", "tzproject", "lumiacheats", "keyser.gg",
        "hxcheats", "0xcheats", "phantomoverlay", "keyauth.win", "keyauth.cc",
        "KeyAuthApp", "skCrypt", "pcileech", "leechcore.dll", "FTD3XX.dll",
        "kmbox", "kdmapper", "iqvw64e", "TriggerServerEvent", "LoadResourceFile"
    ];

    private static readonly string[] TierBApiTokens =
    [
        "SetWindowDisplayAffinity", "NtWriteVirtualMemory", "VirtualAllocEx",
        "CreateRemoteThread", "NtCreateThreadEx", "ZwMapViewOfSection",
        "ManualMap", "ImGui", "D3D11CreateDeviceAndSwapChain",
        "Direct3DCreate9", "Aimbot", "SilentAim", "TriggerBot",
        "NoRecoil", "MagicBullet", "GodMode", "Wallhack", "BoxESP", "SkeletonESP"
    ];

    private static readonly string[] ThreatNameTokens =
    [
        "eulen", "redengine", "skript", "susano", "macho", "gosth",
        "tzproject", "tzx", "lumia", "keyser", "hxcheats", "0xcheats",
        "phantomoverlay", "keyauth", "cheatengine", "processhacker",
        "systeminformer", "xenos", "extremeinjector", "kdmapper", "drvmap",
        "reclass", "x64dbg", "x32dbg", "pcileech", "leechcore", "kmbox",
        "makcu", "interception", "hidhide", "autohotkey", "tinytask",
        "clumsy", "netlimiter", "usboblivion", "sdelete", "ccleaner",
        "bleachbit", "privazer", "bcwipe", "eraser", "cleanmgrplus",
        "lastactivityview", "winprefetchview", "hxd", "spoofer", "woofer",
        "aimbot", "triggerbot", "wallhack", "norecoil", "injector",
        "bypass", "dnspy"
    ];

    private static readonly HashSet<string> WindowsSystemNoiseNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost", "svchost.exe", "backgroundtaskhost", "backgroundtaskhost.exe",
        "searchprotocolhost", "searchprotocolhost.exe", "searchindexer", "searchindexer.exe",
        "searchfilterhost", "searchfilterhost.exe", "runtimebroker", "runtimebroker.exe",
        "dllhost", "dllhost.exe", "taskhostw", "taskhostw.exe", "tiworker", "tiworker.exe",
        "trustedinstaller", "trustedinstaller.exe", "compattelrunner", "compattelrunner.exe",
        "mousocoreworker", "mousocoreworker.exe", "msmpeng", "msmpeng.exe",
        "nisserv", "nisserv.exe", "smartscreen", "smartscreen.exe", "sihost", "sihost.exe",
        "ctfmon", "ctfmon.exe", "fontdrvhost", "fontdrvhost.exe", "dwm", "dwm.exe",
        "csrss", "csrss.exe", "smss", "smss.exe", "lsass", "lsass.exe",
        "wininit", "wininit.exe", "winlogon", "winlogon.exe", "services", "services.exe",
        "spoolsv", "spoolsv.exe", "wmiprvse", "wmiprvse.exe", "wmiadap", "wmiadap.exe",
        "audiodg", "audiodg.exe", "conhost", "conhost.exe", "consent", "consent.exe",
        "musnotification", "musnotification.exe", "usoclient", "usoclient.exe",
        "waasmedicagent", "waasmedicagent.exe", "wuauclt", "wuauclt.exe",
        "edgeupdate", "edgeupdate.exe", "microsoftedgeupdate", "microsoftedgeupdate.exe",
        "onedrive", "onedrive.exe", "startmenuexperiencehost", "startmenuexperiencehost.exe",
        "shellexperiencehost", "shellexperiencehost.exe", "textinputhost", "textinputhost.exe",
        "lockapp", "lockapp.exe", "applicationframehost", "applicationframehost.exe",
        "widgets", "widgets.exe", "phoneexperiencehost", "phoneexperiencehost.exe",
        "gamebar", "gamebar.exe", "sgrmbroker", "sgrmbroker.exe",
        "securityhealthservice", "securityhealthservice.exe", "mpcmdrun", "mpcmdrun.exe",
        "ngen", "ngen.exe", "mscorsvw", "mscorsvw.exe", "werfault", "werfault.exe",
        "sppsvc", "sppsvc.exe", "wbengine", "wbengine.exe", "defrag", "defrag.exe"
    };

    private static readonly string[] MasqueradeProtectedNames =
    [
        "svchost", "csrss", "lsass", "dwm", "conhost", "explorer",
        "smss", "services", "winlogon", "runtimebroker", "taskhostw",
        "spoolsv", "dllhost", "wininit", "sihost"
    ];

    internal static bool IsKnownThreatName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        var compact = NormalizeCompact(name);
        if (compact.Length == 0) return false;
        foreach (var token in ThreatNameTokens)
        {
            if (compact.Contains(token, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    internal static bool IsWindowsSystemNoise(string? name, string? fullPath)
    {
        if (!string.IsNullOrWhiteSpace(fullPath))
        {
            var isUnderWindows =
                fullPath.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase) ||
                fullPath.StartsWith(@"\Device\HarddiskVolume", StringComparison.OrdinalIgnoreCase) &&
                fullPath.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase);

            if (!isUnderWindows && !IsKnownPrefetchOrSystemOnlyPath(fullPath))
                return false;
        }

        if (string.IsNullOrWhiteSpace(name)) return false;
        var baseName = name.EndsWith(".pf", StringComparison.OrdinalIgnoreCase)
            ? StripPrefetchHash(name)
            : name;

        return WindowsSystemNoiseNames.Contains(baseName);
    }

    private static bool IsKnownPrefetchOrSystemOnlyPath(string path) =>
        path.StartsWith(@"C:\Windows\Prefetch\", StringComparison.OrdinalIgnoreCase);

    internal static string StripPrefetchHash(string pfFileName)
    {
        var noPf = pfFileName.EndsWith(".pf", StringComparison.OrdinalIgnoreCase)
            ? pfFileName[..^3]
            : pfFileName;
        var dash = noPf.LastIndexOf('-');
        return dash > 0 && noPf[(dash + 1)..].Length == 8 ? noPf[..dash] : noPf;
    }

    internal static bool IsSuspiciousUserPath(string? fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath)) return false;
        if (fullPath.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
            fullPath.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ||
            fullPath.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase) ||
            fullPath.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase) ||
            fullPath.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase))
            return true;

        if (fullPath.Length >= 3 && char.IsAsciiLetter(fullPath[0]) && fullPath[1] == ':' && fullPath[2] == '\\')
        {
            var drive = char.ToUpperInvariant(fullPath[0]);
            if (drive is >= 'E' and <= 'Z') return true;
        }

        return false;
    }

    internal static bool IsMasqueradingSystemProcess(string? processNameNoExt, string? fullPath)
    {
        if (string.IsNullOrWhiteSpace(processNameNoExt) || string.IsNullOrWhiteSpace(fullPath))
            return false;

        var norm = processNameNoExt.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? processNameNoExt[..^4]
            : processNameNoExt;

        var protectedName = false;
        foreach (var sysName in MasqueradeProtectedNames)
        {
            if (norm.Equals(sysName, StringComparison.OrdinalIgnoreCase))
            {
                protectedName = true;
                break;
            }
        }
        if (!protectedName) return false;

        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(winDir)) winDir = @"C:\Windows";
        var prefix = winDir.TrimEnd('\\') + @"\";
        return !fullPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
               !fullPath.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase);
    }

    internal static int GetArtifactPriorityTier(string? name, string? fullPath)
    {
        if (IsKnownThreatName(name) || IsKnownThreatName(fullPath)) return 0;
        if (IsSuspiciousUserPath(fullPath)) return 1;
        if (IsWindowsSystemNoise(name, fullPath)) return 3;
        return 2;
    }

    internal static BinaryHeuristicResult? InspectBinary(string path, ref long budgetRemaining)
    {
        if (budgetRemaining < 512) return null;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0) return null;
            var toRead = (int)Math.Min(Math.Min(info.Length, DefaultInspectBytesPerFile), budgetRemaining);
            if (toRead < 128) return null;

            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536);
            var buffer = new byte[toRead];
            var total = 0;
            while (total < toRead)
            {
                var n = fs.Read(buffer, total, toRead - total);
                if (n == 0) break;
                total += n;
            }
            budgetRemaining = Math.Max(0, budgetRemaining - total);
            if (total < 128) return null;
            return InspectPeBytes(buffer.AsSpan(0, total));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            return null;
        }
    }

    internal static BinaryHeuristicResult InspectPeBytes(ReadOnlySpan<byte> data)
    {
        var rules = new List<string>();
        string? packerSection = null;
        var maxEntropy = 0.0;

        if (IsValidPeHeader(data, out var coffOffset, out var sectionCount, out var optionalSize))
        {
            var sectionTableStart = coffOffset + 20 + optionalSize;
            for (var i = 0; i < Math.Min((int)sectionCount, 32); i++)
            {
                var off = sectionTableStart + i * 40;
                if (off + 40 > data.Length) break;

                var rawName = Encoding.ASCII.GetString(data.Slice(off, 8)).TrimEnd('\0', ' ');
                if (packerSection is null && !string.IsNullOrEmpty(rawName))
                {
                    foreach (var p in PackerSections)
                    {
                        if (rawName.Equals(p, StringComparison.OrdinalIgnoreCase) ||
                            rawName.StartsWith(p, StringComparison.OrdinalIgnoreCase))
                        {
                            packerSection = rawName;
                            break;
                        }
                    }
                }

                var rawSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off + 16, 4));
                var rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off + 20, 4));
                var characteristics = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(off + 36, 4));
                var isExecOrCode = (characteristics & 0x20000020u) != 0;

                if (rawSize >= 512 && rawPtr < (uint)data.Length && (isExecOrCode || packerSection is not null))
                {
                    var sliceLen = (int)Math.Min(rawSize, (uint)(data.Length - (int)rawPtr));
                    if (sliceLen >= 512)
                    {
                        var ent = ComputeEntropy(data.Slice((int)rawPtr, Math.Min(sliceLen, 256 * 1024)));
                        if (ent > maxEntropy) maxEntropy = ent;
                    }
                }
            }

            if (maxEntropy == 0.0 && data.Length >= 1024)
            {
                var bodyStart = Math.Min(1024, data.Length);
                maxEntropy = ComputeEntropy(data[bodyStart..Math.Min(data.Length, bodyStart + 256 * 1024)]);
            }
        }
        else if (data.Length >= 1024)
        {
            maxEntropy = ComputeEntropy(data[..Math.Min(data.Length, 256 * 1024)]);
        }

        if (packerSection is not null)
            rules.Add(packerSection.TrimStart('.'));

        var tierACount = 0;
        var hasLoadResourceFile = false;
        var hasCitizenScriptingLua = false;

        foreach (var sig in TierASignatures)
        {
            if (!ContainsAsciiOrUtf16IgnoreCase(data, sig)) continue;
            if (sig.Equals("LoadResourceFile", StringComparison.Ordinal))
            {
                hasLoadResourceFile = true;
                continue;
            }
            tierACount++;
            rules.Add(sig);
            if (rules.Count >= 6) break;
        }

        if (hasLoadResourceFile)
        {
            hasCitizenScriptingLua = ContainsAsciiOrUtf16IgnoreCase(data, "citizen-scripting-lua");
            if (hasCitizenScriptingLua || rules.Count > 0)
            {
                tierACount++;
                if (rules.Count < 6) rules.Add("LoadResourceFile");
            }
        }

        var tierBCount = 0;
        foreach (var api in TierBApiTokens)
        {
            if (!ContainsAsciiOrUtf16IgnoreCase(data, api)) continue;
            tierBCount++;
            if (rules.Count < 6) rules.Add(api);
        }

        var isHeuristicMatch = tierACount >= 1 || tierBCount >= 2;
        var isPacked = (packerSection is not null && (maxEntropy >= 6.8 || data.Length >= 4096)) ||
                       (data.Length >= 8192 && maxEntropy >= 7.25);

        if (isPacked && maxEntropy >= 7.0 && rules.Count < 6)
            rules.Add(string.Create(CultureInfo.InvariantCulture, $"Entropy-{maxEntropy:0.00}"));

        var summary = BuildSafeRuleSummary(rules);
        return new BinaryHeuristicResult(
            isHeuristicMatch,
            isPacked,
            Math.Round(maxEntropy, 2),
            [.. rules],
            packerSection,
            summary);
    }

    internal static bool HasDirectIndicatorString(ReadOnlySpan<byte> data, out string? matchedRule)
    {
        foreach (var sig in TierASignatures)
        {
            if (sig is "TriggerServerEvent" or "LoadResourceFile") continue;
            if (ContainsAsciiOrUtf16IgnoreCase(data, sig))
            {
                matchedRule = sig;
                return true;
            }
        }

        var tierBHits = 0;
        string? firstHit = null;
        foreach (var api in TierBApiTokens)
        {
            if (!ContainsAsciiOrUtf16IgnoreCase(data, api)) continue;
            tierBHits++;
            firstHit ??= api;
            if (tierBHits >= 2)
            {
                matchedRule = firstHit + " - " + api;
                return true;
            }
        }

        matchedRule = null;
        return false;
    }

    internal static bool IsValidPeHeader(ReadOnlySpan<byte> data) =>
        IsValidPeHeader(data, out _, out _, out _);

    private static bool IsValidPeHeader(ReadOnlySpan<byte> data, out int coffOffset, out ushort sectionCount, out ushort optionalSize)
    {
        coffOffset = 0;
        sectionCount = 0;
        optionalSize = 0;
        if (data.Length < 0x80 || data[0] != (byte)'M' || data[1] != (byte)'Z')
            return false;

        var eLfaNew = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(0x3C, 4));
        if (eLfaNew < 0x40 || eLfaNew > data.Length - 28)
            return false;

        if (data[eLfaNew] != (byte)'P' || data[eLfaNew + 1] != (byte)'E' ||
            data[eLfaNew + 2] != 0 || data[eLfaNew + 3] != 0)
            return false;

        coffOffset = eLfaNew + 4;
        sectionCount = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(coffOffset + 2, 2));
        optionalSize = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(coffOffset + 16, 2));
        return sectionCount is > 0 and <= 64 && optionalSize >= 64;
    }

    internal static double ComputeEntropy(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0) return 0.0;
        Span<int> counts = stackalloc int[256];
        foreach (var b in data)
            counts[b]++;

        var entropy = 0.0;
        double len = data.Length;
        for (var i = 0; i < 256; i++)
        {
            var c = counts[i];
            if (c == 0) continue;
            var p = c / len;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    internal static bool ContainsAsciiOrUtf16IgnoreCase(ReadOnlySpan<byte> haystack, string needle)
    {
        if (string.IsNullOrEmpty(needle) || haystack.Length < needle.Length)
            return false;

        var needleSpan = needle.AsSpan();
        var len = needleSpan.Length;
        var firstUpper = ToAsciiUpper((byte)needleSpan[0]);
        var firstLower = ToAsciiLower((byte)needleSpan[0]);

        // ASCII case-insensitive scan
        var asciiLimit = haystack.Length - len;
        for (var i = 0; i <= asciiLimit; i++)
        {
            var b = haystack[i];
            if (b != firstUpper && b != firstLower) continue;
            var match = true;
            for (var j = 1; j < len; j++)
            {
                if (!AsciiEqualIgnoreCase(haystack[i + j], (byte)needleSpan[j]))
                {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }

        // UTF-16LE case-insensitive scan
        var utf16Len = len * 2 - 1;
        if (haystack.Length >= utf16Len)
        {
            var utf16Limit = haystack.Length - utf16Len;
            for (var i = 0; i <= utf16Limit; i++)
            {
                var b = haystack[i];
                if ((b != firstUpper && b != firstLower) || haystack[i + 1] != 0) continue;
                var match = true;
                for (var j = 1; j < len; j++)
                {
                    var idx = i + j * 2;
                    if (!AsciiEqualIgnoreCase(haystack[idx], (byte)needleSpan[j]) ||
                        (j < len - 1 && haystack[idx + 1] != 0))
                    {
                        match = false;
                        break;
                    }
                }
                if (match) return true;
            }
        }

        return false;
    }

    private static byte ToAsciiUpper(byte b) => b is >= (byte)'a' and <= (byte)'z' ? (byte)(b - 32) : b;
    private static byte ToAsciiLower(byte b) => b is >= (byte)'A' and <= (byte)'Z' ? (byte)(b + 32) : b;
    private static bool AsciiEqualIgnoreCase(byte a, byte b) => ToAsciiLower(a) == ToAsciiLower(b);

    internal static string BuildSafeRuleSummary(IEnumerable<string> rules)
    {
        var sb = new StringBuilder();
        foreach (var raw in rules)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var cleaned = new string(raw.Where(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or ' ').ToArray()).Trim();
            if (cleaned.Length == 0) continue;
            if (sb.Length > 0)
            {
                if (sb.Length + 3 + cleaned.Length > 95) break;
                sb.Append(" - ");
            }
            else if (cleaned.Length > 95)
            {
                cleaned = cleaned[..95];
            }
            sb.Append(cleaned);
        }
        return sb.Length > 0 ? sb.ToString() : "heuristic";
    }

    private static string NormalizeCompact(string value)
    {
        Span<char> buf = value.Length <= 256 ? stackalloc char[value.Length] : new char[value.Length];
        var pos = 0;
        foreach (var c in value)
        {
            if (char.IsAsciiLetterOrDigit(c))
                buf[pos++] = c;
        }
        return new string(buf[..pos]);
    }
}
