using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Wire;

namespace Fosheptic.Scanner.Storage;

internal static partial class PiiRedactor
{
    internal static string Redact(string text) =>
        Redact(text, Environment.UserName, Environment.MachineName);

    internal static string Redact(string text, string? userName, string? machineName)
    {
        if (string.IsNullOrEmpty(text))
            return text ?? string.Empty;

        var result = text;

        // 1. Mask C:\Users\<name> (both standard backslash and JSON-escaped double-backslash forms)
        result = UsersPathRegex().Replace(result, "$1<REDACTED>");

        // 2. Mask MAC addresses before IP/name passes
        result = MacAddressRegex().Replace(result, "<REDACTED_MAC>");

        // 3. Mask private RFC1918 IPv4 addresses (10.x.x.x, 172.16-31.x.x, 192.168.x.x)
        result = PrivateIpv4Regex().Replace(result, "<REDACTED_IP>");

        // 4. Mask MachineName and UserName if non-trivial (>= 2 chars)
        if (!string.IsNullOrWhiteSpace(machineName) && machineName.Trim().Length >= 2)
        {
            var escapedHost = Regex.Escape(machineName.Trim());
            result = Regex.Replace(
                result,
                $@"(?<![A-Za-z0-9]){escapedHost}(?![A-Za-z0-9])",
                "<REDACTED_HOST>",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        }

        if (!string.IsNullOrWhiteSpace(userName) && userName.Trim().Length >= 2)
        {
            var escapedUser = Regex.Escape(userName.Trim());
            result = Regex.Replace(
                result,
                $@"(?<![A-Za-z0-9]){escapedUser}(?![A-Za-z0-9])",
                "<REDACTED_USER>",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        }

        return result;
    }

    [GeneratedRegex(@"([A-Za-z]:\\{1,2}Users\\{1,2})([^\\/\s""',;:|<>]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UsersPathRegex();

    [GeneratedRegex(@"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b", RegexOptions.CultureInvariant)]
    private static partial Regex MacAddressRegex();

    [GeneratedRegex(@"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b", RegexOptions.CultureInvariant)]
    private static partial Regex PrivateIpv4Regex();
}

internal static class ReportExporter
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    private static string E(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);

    internal static string ToHtml(StoredScanRecord record, string language = "en")
    {
        ArgumentNullException.ThrowIfNull(record);
        var tr = string.Equals(language, "tr", StringComparison.OrdinalIgnoreCase);
        var triage = SmartTriage.Evaluate(record.Report, record.Analysis);
        var usb = UsbForensics.Analyze(record.Report);

        var sb = new StringBuilder(16384);
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine($"<html lang=\"{(tr ? "tr" : "en")}\">");
        sb.AppendLine("<head><meta charset=\"utf-8\">");
        sb.AppendLine($"<title>Fosheptic — {E(record.Id)}</title>");
        sb.AppendLine("<style>");
        sb.AppendLine("body{margin:0;padding:32px;background:#030405;color:#E2E8F0;font-family:'Segoe UI',system-ui,sans-serif;line-height:1.5}");
        sb.AppendLine(".wrap{max-width:1180px;margin:0 auto}");
        sb.AppendLine(".card{background:#090B0E;border:1px solid #1E293B;border-radius:12px;padding:20px;margin-bottom:18px}");
        sb.AppendLine("h1,h2,h3{margin:0 0 10px 0;color:#F8FAFC} h1{font-size:22px} h2{font-size:16px}");
        sb.AppendLine(".muted{color:#94A3B8;font-size:13px} .mono{font-family:Consolas,monospace;font-size:12px;word-break:break-all}");
        sb.AppendLine(".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:18px}");
        sb.AppendLine(".kpi{background:#0D1117;border:1px solid #1E293B;border-radius:10px;padding:14px}");
        sb.AppendLine(".kpi-val{font-size:22px;font-weight:700;color:#F8FAFC;margin-top:4px}");
        sb.AppendLine(".pill{display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid #334155;background:#111827;color:#E2E8F0}");
        sb.AppendLine(".sev-critical{background:#3B0D14;border-color:#991B1B;color:#FCA5A5}");
        sb.AppendLine(".sev-high,.sev-review{background:#3B1F0A;border-color:#9A3412;color:#FDBA74}");
        sb.AppendLine(".sev-medium,.sev-notice{background:#0D202C;border-color:#1D4B66;color:#7DD3FC}");
        sb.AppendLine(".sev-clean,.sev-low{background:#0B261A;border-color:#166534;color:#86EFAC}");
        sb.AppendLine("table{width:100%;border-collapse:collapse;font-size:13px} th,td{padding:8px 10px;border-bottom:1px solid #1E293B;text-align:left;vertical-align:top}");
        sb.AppendLine("th{color:#94A3B8;font-size:11px;text-transform:uppercase;letter-spacing:.05em}");
        sb.AppendLine("</style></head><body><div class=\"wrap\">");

        var verdictClass = triage.VerdictKey is "critical" or "high" ? "sev-" + triage.VerdictKey
            : triage.VerdictKey == "medium" ? "sev-medium" : "sev-clean";

        sb.AppendLine("<div class=\"card\">");
        sb.AppendLine("<div style=\"display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap\">");
        sb.AppendLine($"<div><h1>FOSHEPTIC — {(tr ? "Sistem Tarama ve Sınıflandırma Raporu" : "Windows System Scan & Classification Report")}</h1>");
        sb.AppendLine($"<div class=\"muted\">{E(record.MachineName)} · {E(record.CreatedAt.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture))} · {Math.Round(record.DurationMs / 1000.0, 2).ToString(CultureInfo.InvariantCulture)}s · ID: <span class=\"mono\">{E(record.Id)}</span></div></div>");
        sb.AppendLine($"<span class=\"pill {verdictClass}\">{E(triage.VerdictLabel)} · {triage.RiskScore}/100</span>");
        sb.AppendLine("</div>");
        sb.AppendLine($"<p style=\"margin:12px 0 0 0\">{E(triage.VerdictSummary)}</p>");
        sb.AppendLine("</div>");

        sb.AppendLine("<div class=\"grid\">");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"muted\">{(tr ? "Toplam Kanıt" : "Total Items")}</div><div class=\"kpi-val\">{record.EvidenceCount}</div></div>");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"muted\">{(tr ? "Doğrulanmış OS" : "Verified Windows OS")}</div><div class=\"kpi-val\">{triage.WindowsOsCount}</div></div>");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"muted\">{(tr ? "Güvenilir 3. Parti" : "Trusted 3rd-Party")}</div><div class=\"kpi-val\">{triage.TrustedThirdPartyCount}</div></div>");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"muted\">{(tr ? "İmzasız / Araç" : "Unsigned / Utilities")}</div><div class=\"kpi-val\">{triage.UnsignedSoftwareCount + triage.SystemUtilityCount}</div></div>");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"muted\">{(tr ? "Şüpheli / Anomali" : "Suspicious Findings")}</div><div class=\"kpi-val\">{triage.SuspiciousFindings.Count}</div></div>");
        sb.AppendLine($"<div class=\"kpi\"><div class=\"muted\">{(tr ? "Toplayıcılar" : "Collectors")}</div><div class=\"kpi-val\">{record.AssessedCollectors}/{record.TotalCollectors}</div></div>");
        sb.AppendLine("</div>");

        sb.AppendLine($"<div class=\"card\"><h2>{(tr ? "Şüpheli & Anomali Bulguları" : "Suspicious & Anomalous Findings")} ({triage.SuspiciousFindings.Count})</h2>");
        if (triage.SuspiciousFindings.Count == 0)
        {
            sb.AppendLine($"<p class=\"muted\">{(tr ? "Doğrulanmış şüpheli anomali bulunmadı." : "No suspicious or anomalous findings detected.")}</p>");
        }
        else
        {
            sb.AppendLine($"<table><thead><tr><th>{(tr ? "Seviye" : "Severity")}</th><th>{(tr ? "Bulgu" : "Finding")}</th><th>{(tr ? "Yayıncı" : "Publisher")}</th><th>{(tr ? "Kaynak" : "Source")}</th><th>{(tr ? "Yol / Ayrıntı" : "Path / Detail")}</th></tr></thead><tbody>");
            foreach (var f in triage.SuspiciousFindings)
            {
                var sevCss = f.Severity is "critical" ? "sev-critical" : f.Severity == "high" ? "sev-high" : "sev-medium";
                sb.AppendLine($"<tr><td><span class=\"pill {sevCss}\">{E(f.Severity.ToUpperInvariant())}</span></td><td><strong>{E(f.Title)}</strong><div class=\"muted\">{E(f.ClassificationReason)}</div></td><td>{E(f.Publisher)}</td><td>{E(f.SourceLabel)}</td><td class=\"mono\">{E(f.Path)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }
        sb.AppendLine("</div>");

        sb.AppendLine($"<div class=\"card\"><h2>{(tr ? "Sistem & Yönetici Araçları" : "System & Admin Utilities")} ({triage.DualUseTools.Count})</h2>");
        if (triage.DualUseTools.Count == 0)
        {
            sb.AppendLine($"<p class=\"muted\">{(tr ? "Sistem/yönetici aracı tespit edilmedi." : "No system/admin utility entries detected.")}</p>");
        }
        else
        {
            sb.AppendLine($"<table><thead><tr><th>{(tr ? "Seviye" : "Severity")}</th><th>{(tr ? "Araç" : "Utility")}</th><th>{(tr ? "Kategori" : "Category")}</th><th>{(tr ? "Yol" : "Path")}</th></tr></thead><tbody>");
            foreach (var t in triage.DualUseTools)
            {
                var sevCss = t.Severity == "high" ? "sev-high" : "sev-medium";
                sb.AppendLine($"<tr><td><span class=\"pill {sevCss}\">{E(t.Severity.ToUpperInvariant())}</span></td><td><strong>{E(t.Title)}</strong><div class=\"muted\">{E(t.ActionHint)}</div></td><td>{E(t.Subcategory)}</td><td class=\"mono\">{E(t.Path)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }
        sb.AppendLine("</div>");

        sb.AppendLine($"<div class=\"card\"><h2>{(tr ? "Toplayıcı Sağlık Matrisi" : "Collector Health Matrix")} ({record.Analysis.Coverage.Length})</h2>");
        sb.AppendLine($"<table><thead><tr><th>{(tr ? "Toplayıcı" : "Collector")}</th><th>{(tr ? "Durum" : "Status")}</th><th>{(tr ? "Kayıt" : "Items")}</th><th>{(tr ? "Açıklama" : "Notes")}</th></tr></thead><tbody>");
        foreach (var c in record.Analysis.Coverage)
        {
            sb.AppendLine($"<tr><td><strong>{E(c.Title)}</strong> <span class=\"mono muted\">({E(c.Id)})</span></td><td><span class=\"pill\">{E(EvidenceAnalysis.StatusLabel(c.Status))}</span></td><td>{c.Count}</td><td class=\"muted\">{E(c.Explanation)}</td></tr>");
        }
        sb.AppendLine("</tbody></table></div>");

        sb.AppendLine($"<div class=\"card\"><h2>{(tr ? "USB Aygıt Geçmişi" : "USB Devices")} ({usb.Devices.Count})</h2>");
        if (usb.Devices.Count == 0)
        {
            sb.AppendLine($"<p class=\"muted\">{(tr ? "USB aygıt kaydı bulunmadı." : "No USB device records captured.")}</p>");
        }
        else
        {
            sb.AppendLine($"<table><thead><tr><th>{(tr ? "Üretici" : "Vendor")}</th><th>VID / PID</th><th>{(tr ? "İlk Bağlantı" : "First Seen")}</th><th>{(tr ? "Son Bağlantı" : "Last Seen")}</th></tr></thead><tbody>");
            foreach (var d in usb.Devices)
            {
                sb.AppendLine($"<tr><td><strong>{E(d.Vendor)}</strong><div class=\"muted mono\">{E(d.Summary)}</div></td><td class=\"mono\">{E(d.VidPidDisplay)}</td><td>{E(d.FirstSeenDisplay)}</td><td>{E(d.LastSeenDisplay)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }
        sb.AppendLine("</div>");

        sb.AppendLine("</div></body></html>");
        return sb.ToString();
    }

    internal static string ToMarkdown(StoredScanRecord record, string language = "en")
    {
        ArgumentNullException.ThrowIfNull(record);
        var tr = string.Equals(language, "tr", StringComparison.OrdinalIgnoreCase);
        var triage = SmartTriage.Evaluate(record.Report, record.Analysis);
        var usb = UsbForensics.Analyze(record.Report);

        static string MdCell(string? v) => (v ?? "").Replace("|", "\\|", StringComparison.Ordinal).Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);

        var sb = new StringBuilder(4096);
        sb.AppendLine($"# FOSHEPTIC — {(tr ? "Sistem Tarama ve Sınıflandırma Raporu" : "Windows System Scan & Classification Report")}");
        sb.AppendLine();
        sb.AppendLine($"- **ID:** `{record.Id}`");
        sb.AppendLine($"- **{(tr ? "Bilgisayar" : "Machine")}:** `{record.MachineName}`");
        sb.AppendLine($"- **{(tr ? "Tarih" : "Timestamp")}:** {record.CreatedAt.ToLocalTime():yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"- **{(tr ? "Süre" : "Duration")}:** {Math.Round(record.DurationMs / 1000.0, 2).ToString(CultureInfo.InvariantCulture)}s");
        sb.AppendLine($"- **{(tr ? "Karar" : "Verdict")}:** **{triage.VerdictLabel}** (`{triage.RiskScore}/100`)");
        sb.AppendLine($"- **{(tr ? "Sınıflandırma" : "Classification Breakdown")}:** {triage.WindowsOsCount} OS | {triage.TrustedThirdPartyCount} Trusted 3rd-Party | {triage.UnsignedSoftwareCount} Unsigned | {triage.SystemUtilityCount} Utilities | {triage.SuspiciousCount} Suspicious");
        sb.AppendLine($"- **{(tr ? "Özet" : "Summary")}:** {triage.VerdictSummary}");
        sb.AppendLine();

        sb.AppendLine($"## {(tr ? "Şüpheli & Anomali Bulguları" : "Suspicious & Anomalous Findings")} ({triage.SuspiciousFindings.Count})");
        if (triage.SuspiciousFindings.Count == 0)
        {
            sb.AppendLine(tr ? "_Doğrulanmış şüpheli anomali bulunmadı._" : "_No suspicious or anomalous findings detected._");
        }
        else
        {
            sb.AppendLine("| Severity | Finding | Publisher | Source | Path |");
            sb.AppendLine("| --- | --- | --- | --- | --- |");
            foreach (var f in triage.SuspiciousFindings)
                sb.AppendLine($"| `{f.Severity.ToUpperInvariant()}` | {MdCell(f.Title)} | {MdCell(f.Publisher)} | {MdCell(f.SourceLabel)} | `{MdCell(f.Path)}` |");
        }
        sb.AppendLine();

        sb.AppendLine($"## {(tr ? "Sistem & Yönetici Araçları" : "System & Admin Utilities")} ({triage.DualUseTools.Count})");
        if (triage.DualUseTools.Count == 0)
        {
            sb.AppendLine(tr ? "_Sistem/yönetici aracı tespit edilmedi._" : "_No system/admin utility entries detected._");
        }
        else
        {
            sb.AppendLine("| Severity | Utility | Category | Path |");
            sb.AppendLine("| --- | --- | --- | --- |");
            foreach (var t in triage.DualUseTools)
                sb.AppendLine($"| `{t.Severity.ToUpperInvariant()}` | {MdCell(t.Title)} | {MdCell(t.Subcategory)} | `{MdCell(t.Path)}` |");
        }
        sb.AppendLine();

        sb.AppendLine($"## {(tr ? "Toplayıcı Kapsamı" : "Collector Coverage")} ({record.AssessedCollectors}/{record.TotalCollectors})");
        sb.AppendLine("| Collector | Status | Items |");
        sb.AppendLine("| --- | --- | --- |");
        foreach (var c in record.Analysis.Coverage)
            sb.AppendLine($"| {MdCell(c.Title)} (`{c.Id}`) | {MdCell(EvidenceAnalysis.StatusLabel(c.Status))} | {c.Count} |");
        sb.AppendLine();

        sb.AppendLine($"## {(tr ? "USB Aygıt Geçmişi" : "USB Device History")} ({usb.Devices.Count})");
        if (usb.Devices.Count == 0)
        {
            sb.AppendLine(tr ? "_USB aygıt kaydı bulunmadı._" : "_No USB devices recorded._");
        }
        else
        {
            sb.AppendLine("| Vendor | VID / PID | First Seen | Last Seen |");
            sb.AppendLine("| --- | --- | --- | --- |");
            foreach (var d in usb.Devices)
                sb.AppendLine($"| {MdCell(d.Vendor)} | `{MdCell(d.VidPidDisplay)}` | {MdCell(d.FirstSeenDisplay)} | {MdCell(d.LastSeenDisplay)} |");
        }
        return sb.ToString();
    }

    internal static void ExportHtmlToFile(StoredScanRecord record, string path, string language = "en") =>
        WriteAtomicText(path, ToHtml(record, language));

    internal static void ExportMarkdownToFile(StoredScanRecord record, string path, string language = "en") =>
        WriteAtomicText(path, ToMarkdown(record, language));

    internal static string ToJson(StoredScanRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        return JsonSerializer.Serialize(record, JsonOptions);
    }

    internal static void ExportJsonToFile(StoredScanRecord record, string path) =>
        WriteAtomicText(path, ToJson(record));

    internal static string ToRedactedJson(StoredScanRecord record, string? userName = null, string? machineName = null)
    {
        ArgumentNullException.ThrowIfNull(record);
        var json = JsonSerializer.Serialize(record, JsonOptions);
        return PiiRedactor.Redact(
            json,
            userName ?? Environment.UserName,
            machineName ?? Environment.MachineName);
    }

    internal static string ToRedactedJson(ScanReport report, string? userName = null, string? machineName = null)
    {
        ArgumentNullException.ThrowIfNull(report);
        var json = JsonSerializer.Serialize(report, JsonOptions);
        return PiiRedactor.Redact(
            json,
            userName ?? Environment.UserName,
            machineName ?? Environment.MachineName);
    }

    internal static void ExportRedactedJson(StoredScanRecord record, string path, string? userName = null, string? machineName = null) =>
        WriteAtomicText(path, ToRedactedJson(record, userName, machineName));

    internal static void ExportRedactedJson(ScanReport report, string path, string? userName = null, string? machineName = null) =>
        WriteAtomicText(path, ToRedactedJson(report, userName, machineName));

    private static void WriteAtomicText(string path, string content)
    {
        if (string.IsNullOrWhiteSpace(path)) throw new ArgumentException("Specify a valid file path.", nameof(path));
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        var tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(tmp, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tmp, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp))
            {
                try { File.Delete(tmp); } catch { }
            }
        }
    }
}
