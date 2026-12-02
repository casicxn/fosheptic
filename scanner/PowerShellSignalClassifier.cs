using System.Text;
using System.Text.RegularExpressions;

namespace Fosheptic.Scanner;

// Local lexical pattern review, not execution or a complete PowerShell interpreter.
// Only fixed signal IDs leave this class. Quoted content and comments are omitted.
internal static class PowerShellSignalClassifier
{
    internal const int MaxCharacters = 16 * 1024;
    private sealed record Token(string Value, bool Command, int Position, int Group);
    private static readonly Regex WebhookPattern = new(@"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[^\s'""`)]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));
    private static readonly Regex BearerPattern = new(@"\bBearer\s+[A-Za-z0-9\-._~+/]+=*",
        RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));
    private static readonly Regex JwtPattern = new(@"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));
    private static readonly HashSet<string> SkippedKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "if", "else", "elseif", "foreach", "for", "while", "do", "switch", "try", "catch", "finally",
        "return", "break", "continue", "throw", "param", "function", "filter", "begin", "process", "end"
    };

    internal static string[] Classify(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > MaxCharacters) return [];
        var tokens = Tokens(text);
        if (tokens is null) return [];
        var signals = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i];
            if (!token.Command) continue;
            var command = token.Value[(token.Value.LastIndexOf('\\') + 1)..].ToLowerInvariant();
            var arguments = tokens.Skip(i + 1).TakeWhile(t => t.Group == token.Group && !t.Command).Select(t => t.Value).ToArray();
            if (command == "set-mppreference" && DisablesProtection(arguments)) signals.Add("protection-disable");
            if (command == "clear-eventlog" && arguments.Length > 0 ||
                command is "wevtutil" or "wevtutil.exe" && arguments.FirstOrDefault()?.ToLowerInvariant() is "cl" or "clear-log")
                signals.Add("eventlog-clear");
            if (command is "powershell" or "powershell.exe" or "pwsh" or "pwsh.exe" &&
                arguments.Any(a => a.Equals("-EncodedCommand", StringComparison.OrdinalIgnoreCase) || a.Equals("-enc", StringComparison.OrdinalIgnoreCase)))
                signals.Add("encoded-launch");
            if (command is "iex" or "invoke-expression" && tokens.Any(t => Math.Abs(t.Position - token.Position) <= 1024 &&
                    (t.Value.EndsWith(".DownloadString", StringComparison.OrdinalIgnoreCase) ||
                     t.Value.Equals("DownloadString", StringComparison.OrdinalIgnoreCase) ||
                     t.Command && t.Value.Equals("Invoke-WebRequest", StringComparison.OrdinalIgnoreCase))))
                signals.Add("download-execute");
        }
        return signals.Order(StringComparer.Ordinal).ToArray();
    }

    internal static string? ExtractPrimaryCommand(string? text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > MaxCharacters) return null;
        var tokens = Tokens(text);
        if (tokens is null || tokens.Count == 0) return null;
        string? fallback = null;
        foreach (var token in tokens)
        {
            if (!token.Command) continue;
            var raw = token.Value;
            if (raw.StartsWith('$') || raw.StartsWith('[') || raw is "<quoted>") continue;
            var slash = Math.Max(raw.LastIndexOf('\\'), raw.LastIndexOf('/'));
            var candidate = (slash >= 0 ? raw[(slash + 1)..] : raw).Trim('\'', '"', '.', ' ', ':');
            if (candidate.Length is < 1 or > 100 ||
                !candidate.Any(char.IsAsciiLetterOrDigit) ||
                !candidate.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or ' '))
                continue;
            fallback ??= candidate;
            if (!SkippedKeywords.Contains(candidate)) return candidate;
        }
        return fallback;
    }

    internal static string? SanitizePreview(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var scrubbed = WebhookPattern.Replace(text, "[redacted-webhook]");
        scrubbed = BearerPattern.Replace(scrubbed, "Bearer [redacted-token]");
        scrubbed = JwtPattern.Replace(scrubbed, "[redacted-jwt]");
        var sb = new StringBuilder(Math.Min(scrubbed.Length, 460));
        var lastSpace = true;
        foreach (var c in scrubbed)
        {
            if (c is '\r' or '\n' or '\t' || char.IsWhiteSpace(c))
            {
                if (!lastSpace) { sb.Append(' '); lastSpace = true; }
            }
            else if (!char.IsControl(c))
            {
                sb.Append(c);
                lastSpace = false;
            }
            if (sb.Length >= 455) break;
        }
        var result = sb.ToString().Trim();
        if (result.Length == 0) return null;
        return result.Length <= 450 ? result : result[..447].TrimEnd() + "...";
    }

    private static bool DisablesProtection(string[] args)
    {
        string[] names = ["-DisableRealtimeMonitoring", "-DisableBehaviorMonitoring", "-DisableIOAVProtection", "-DisableScriptScanning"];
        for (var i = 0; i < args.Length; i++)
        {
            var parts = args[i].Split(':', 2);
            if (!names.Contains(parts[0], StringComparer.OrdinalIgnoreCase)) continue;
            var value = parts.Length == 2 ? parts[1] : i + 1 < args.Length ? args[i + 1] : null;
            if (value?.ToLowerInvariant() is "$true" or "true" or "1") return true;
        }
        return false;
    }

    private static List<Token>? Tokens(string text)
    {
        var result = new List<Token>();
        var command = true;
        var group = 0;
        for (var i = 0; i < text.Length;)
        {
            var c = text[i];
            if (c == '<' && i + 1 < text.Length && text[i + 1] == '#')
            {
                var depth = 1; i += 2;
                while (i < text.Length && depth > 0)
                {
                    if (i + 1 < text.Length && text[i] == '<' && text[i + 1] == '#') { depth++; i += 2; }
                    else if (i + 1 < text.Length && text[i] == '#' && text[i + 1] == '>') { depth--; i += 2; }
                    else i++;
                }
                continue;
            }
            if (c == '#') { while (i < text.Length && text[i] is not ('\r' or '\n')) i++; continue; }
            if (c == '@' && i + 1 < text.Length && text[i + 1] is '\'' or '"')
            {
                var quote = text[i + 1]; i += 2;
                while (i < text.Length)
                {
                    if (text[i] == quote && i + 1 < text.Length && text[i + 1] == '@' &&
                        (i == 0 || text[i - 1] is '\n' or '\r')) { i += 2; break; }
                    i++;
                }
                command = false; continue;
            }
            if (c is '\'' or '"')
            {
                var quote = c; var start = i++;
                while (i < text.Length)
                {
                    if (text[i] == '`' && quote == '"') { i = Math.Min(text.Length, i + 2); continue; }
                    if (text[i] == quote)
                    {
                        if (i + 1 < text.Length && text[i + 1] == quote) { i += 2; continue; }
                        i++; break;
                    }
                    i++;
                }
                result.Add(new("<quoted>", false, start, group)); command = false; continue;
            }
            if (c == '`' && i + 1 < text.Length && text[i + 1] is '\r' or '\n')
            { i += 2; if (i < text.Length && text[i] == '\n') i++; continue; }
            if (c is ';' or '|' or '{' or '}' or '\r' or '\n') { command = true; group++; i++; continue; }
            if (c is '(' or '=' or '&') { command = true; group++; i++; continue; }
            if (char.IsWhiteSpace(c) || c is ')' or ',' or '[' or ']') { i++; continue; }
            var begin = i;
            while (i < text.Length && !char.IsWhiteSpace(text[i]) && text[i] is not (';' or '|' or '{' or '}' or '(' or ')' or '=' or '&' or ',' or '[' or ']' or '\'' or '"' or '#')) i++;
            if (i == begin) { i++; continue; }
            if (result.Count >= 2048) return null;
            result.Add(new(text[begin..i], command, begin, group)); command = false;
        }
        return result;
    }
}
