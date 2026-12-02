using System.IO;
using System.Xml;
using System.Xml.Linq;

namespace Fosheptic.Scanner;

internal static class WindowsEventProjection
{
    internal sealed record Crash(string Application, string? Module, string? ExceptionCode);
    internal const int MaxXmlCharacters = 64 * 1024;

    internal static Crash? CrashFields(string provider, int id, string xml)
    {
        if (!((provider == "Application Error" && id == 1000) || (provider == "Windows Error Reporting" && id == 1001))) return null;
        var fields = Data(xml);
        if (fields is null) return null;
        string? app, module, code;
        if (id == 1000)
        {
            app = fields.GetValueOrDefault("AppName"); module = fields.GetValueOrDefault("ModuleName"); code = fields.GetValueOrDefault("ExceptionCode");
        }
        else
        {
            if (fields.GetValueOrDefault("EventName")?.ToUpperInvariant() is not ("APPCRASH" or "BEX" or "BEX64")) return null;
            app = fields.GetValueOrDefault("P1"); module = fields.GetValueOrDefault("P4"); code = fields.GetValueOrDefault("P7");
        }
        var name = Basename(app);
        if (name is null || !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return null;
        return new(name, Basename(module), HexCode(code));
    }

    internal static string? ScriptBlock(string xml) => Data(xml)?.GetValueOrDefault("ScriptBlockText");

    internal static Dictionary<string, string>? Data(string xml)
    {
        if (xml.Length > MaxXmlCharacters) return null;
        try
        {
            using var input = new StringReader(xml);
            using var reader = XmlReader.Create(input, new XmlReaderSettings {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null,
                MaxCharactersInDocument = MaxXmlCharacters, IgnoreComments = true
            });
            var root = XElement.Load(reader);
            var data = root.Elements().FirstOrDefault(e => e.Name.LocalName == "EventData");
            if (data is null) return [];
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in data.Elements().Take(64))
            {
                var name = item.Attribute("Name")?.Value;
                if (name is not null && name.Length <= 32 && item.Value.Length <= PowerShellSignalClassifier.MaxCharacters)
                    result.TryAdd(name, item.Value);
            }
            return result;
        }
        catch (XmlException) { return null; }
    }

    internal static string? Basename(string? value)
    {
        if (value is null || value.Length > 2048) return null;
        var name = value[(Math.Max(value.LastIndexOf('\\'), value.LastIndexOf('/')) + 1)..];
        return name.Length is >= 1 and <= 100 && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or ' ') ? name : null;
    }

    internal static string? HexCode(string? value)
    {
        if (value is null) return null;
        if (value.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) value = value[2..];
        return value.Length == 8 && value.All(char.IsAsciiHexDigit) ? value.ToUpperInvariant() : null;
    }
}
