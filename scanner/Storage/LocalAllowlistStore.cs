using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Fosheptic.Scanner.Storage;

[JsonConverter(typeof(JsonStringEnumConverter))]
internal enum AllowlistRuleKind
{
    Sha256,
    Signer,
    PathPrefix
}

internal sealed record AllowlistRule(
    string Id,
    AllowlistRuleKind Kind,
    string Value,
    string? Note,
    DateTimeOffset CreatedAt);

internal sealed class LocalAllowlistStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    internal string FilePath { get; }

    internal LocalAllowlistStore(string? filePath = null)
    {
        FilePath = string.IsNullOrWhiteSpace(filePath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FOSHEPTIC", "allowlist.json")
            : filePath;
    }

    internal List<AllowlistRule> LoadRules()
    {
        if (!File.Exists(FilePath))
            return [];

        try
        {
            using var stream = File.OpenRead(FilePath);
            var list = JsonSerializer.Deserialize<List<AllowlistRule>>(stream, JsonOptions);
            if (list is null) return [];
            return list
                .Where(r => !string.IsNullOrWhiteSpace(r.Id) && !string.IsNullOrWhiteSpace(r.Value))
                .ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return [];
        }
    }

    internal AllowlistRule AddRule(AllowlistRuleKind kind, string value, string? note = null)
    {
        var normalized = NormalizeRuleValue(kind, value);
        if (string.IsNullOrWhiteSpace(normalized))
            throw new ArgumentException("Allowlist rule value cannot be empty or invalid.", nameof(value));

        var rules = LoadRules();
        var existing = rules.FirstOrDefault(r =>
            r.Kind == kind &&
            string.Equals(NormalizeRuleValue(r.Kind, r.Value), normalized, StringComparison.OrdinalIgnoreCase));

        if (existing is not null)
        {
            if (note is not null && !string.Equals(existing.Note, note, StringComparison.Ordinal))
            {
                var updated = existing with { Note = note };
                var idx = rules.IndexOf(existing);
                rules[idx] = updated;
                SaveRules(rules);
                return updated;
            }
            return existing;
        }

        var rule = new AllowlistRule(
            Id: Guid.NewGuid().ToString("N")[..12],
            Kind: kind,
            Value: normalized,
            Note: string.IsNullOrWhiteSpace(note) ? null : note.Trim(),
            CreatedAt: DateTimeOffset.UtcNow);

        rules.Add(rule);
        SaveRules(rules);
        return rule;
    }

    internal bool RemoveRule(string id)
    {
        if (string.IsNullOrWhiteSpace(id))
            return false;

        var rules = LoadRules();
        var removed = rules.RemoveAll(r => string.Equals(r.Id, id.Trim(), StringComparison.OrdinalIgnoreCase));
        if (removed == 0)
            return false;

        SaveRules(rules);
        return true;
    }

    internal bool IsAllowed(string? sha256, string? signer, string? path)
    {
        var rules = LoadRules();
        if (rules.Count == 0)
            return false;

        var normHash = NormalizeSha256(sha256);
        var normSigner = NormalizeSigner(signer);
        var normPath = NormalizePath(path);

        foreach (var rule in rules)
        {
            switch (rule.Kind)
            {
                case AllowlistRuleKind.Sha256:
                    if (!string.IsNullOrEmpty(normHash) &&
                        string.Equals(normHash, NormalizeSha256(rule.Value), StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                    break;

                case AllowlistRuleKind.Signer:
                    if (!string.IsNullOrEmpty(normSigner) &&
                        string.Equals(normSigner, NormalizeSigner(rule.Value), StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                    break;

                case AllowlistRuleKind.PathPrefix:
                    var prefix = NormalizePath(rule.Value);
                    if (!string.IsNullOrEmpty(normPath) && !string.IsNullOrEmpty(prefix) &&
                        IsPathUnderPrefix(normPath, prefix))
                    {
                        return true;
                    }
                    break;
            }
        }

        return false;
    }

    internal void SaveRules(IReadOnlyList<AllowlistRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var dir = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        var tmp = FilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(rules, JsonOptions);
        try
        {
            File.WriteAllBytes(tmp, bytes);
            File.Move(tmp, FilePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp))
            {
                try { File.Delete(tmp); } catch { }
            }
        }
    }

    internal static string NormalizeRuleValue(AllowlistRuleKind kind, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        return kind switch
        {
            AllowlistRuleKind.Sha256 => NormalizeSha256(value),
            AllowlistRuleKind.Signer => NormalizeSigner(value),
            AllowlistRuleKind.PathPrefix => NormalizePathPrefixForStorage(value),
            _ => value.Trim()
        };
    }

    private static string NormalizeSha256(string? hash)
    {
        if (string.IsNullOrWhiteSpace(hash)) return string.Empty;
        var clean = hash.Trim().Replace(" ", "", StringComparison.Ordinal).ToLowerInvariant();
        if (clean.Length != 64 || !clean.All(Uri.IsHexDigit))
            return string.Empty;
        return clean;
    }

    private static string NormalizeSigner(string? signer)
    {
        if (string.IsNullOrWhiteSpace(signer)) return string.Empty;
        var trimmed = signer.Trim();
        // If it looks like a hex thumbprint with spaces/colons (40 or 64 hex chars), normalize punctuation out.
        var stripped = trimmed.Replace(" ", "", StringComparison.Ordinal).Replace(":", "", StringComparison.Ordinal);
        if ((stripped.Length == 40 || stripped.Length == 64) && stripped.All(Uri.IsHexDigit))
            return stripped.ToLowerInvariant();
        return trimmed;
    }

    private static string NormalizePathPrefixForStorage(string raw)
    {
        var norm = NormalizePath(raw);
        if (string.IsNullOrEmpty(norm) || norm.Length <= 3)
            return string.Empty; // Reject overly broad drive roots like C:\
        return norm;
    }

    internal static string NormalizePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return string.Empty;
        var norm = path.Trim().Replace('/', '\\');
        while (norm.Contains(@"\\", StringComparison.Ordinal) && !norm.StartsWith(@"\\", StringComparison.Ordinal))
            norm = norm.Replace(@"\\", @"\", StringComparison.Ordinal);
        return norm.Length > 3 ? norm.TrimEnd('\\') : norm;
    }

    internal static bool IsPathUnderPrefix(string normalizedPath, string normalizedPrefix)
    {
        if (normalizedPath.Equals(normalizedPrefix, StringComparison.OrdinalIgnoreCase))
            return true;

        var prefixWithSlash = normalizedPrefix.EndsWith('\\') ? normalizedPrefix : normalizedPrefix + "\\";
        return normalizedPath.StartsWith(prefixWithSlash, StringComparison.OrdinalIgnoreCase);
    }
}
