using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Media;

namespace Fosheptic.Scanner.UI;

internal static class ShellHelpers
{
    public static bool TryCopyText(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                Clipboard.SetDataObject(text, true);
                return true;
            }
            catch (COMException)
            {
                Thread.Sleep(25);
            }
            catch
            {
                return false;
            }
        }
        return false;
    }

    internal static ProcessStartInfo? BuildOpenInExplorerStartInfo(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        try
        {
            var trimmed = path.Trim().Trim('"');
            if (trimmed.Length == 0 || trimmed.Any(char.IsControl)) return null;

            var explorerExe = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "explorer.exe");

            var arg = File.Exists(trimmed)
                ? $"/select,{Path.GetFullPath(trimmed)}"
                : (Directory.Exists(trimmed) ? trimmed : Path.GetDirectoryName(trimmed)) is { Length: > 0 } dir && Directory.Exists(dir)
                    ? Path.GetFullPath(dir)
                    : null;

            if (arg is null) return null;

            var psi = new ProcessStartInfo
            {
                FileName = explorerExe,
                UseShellExecute = false
            };
            psi.ArgumentList.Add(arg);
            return psi;
        }
        catch
        {
            // Ignore restricted or malformed paths
        }
        return null;
    }

    public static bool OpenInExplorer(string? path)
    {
        var psi = BuildOpenInExplorerStartInfo(path);
        if (psi is null) return false;
        try
        {
            Process.Start(psi);
            return true;
        }
        catch
        {
            // Ignore shell launch errors on restricted/invalid paths
            return false;
        }
    }

    public static bool OpenHttpsUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return false;
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri)) return false;
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return false;
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = uri.AbsoluteUri,
                UseShellExecute = true
            });
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 0) bytes = 0;
        if (bytes < 1024) return $"{bytes} B";
        double val = bytes / 1024.0;
        if (val < 1024) return $"{val.ToString("0.0", CultureInfo.InvariantCulture)} KB";
        val /= 1024.0;
        if (val < 1024) return $"{val.ToString("0.0", CultureInfo.InvariantCulture)} MB";
        val /= 1024.0;
        return $"{val.ToString("0.00", CultureInfo.InvariantCulture)} GB";
    }

    public static string FormatDuration(double durationMs)
    {
        if (durationMs <= 0) return UiText.Pick("0.0 sn", "0.0s");
        var seconds = durationMs / 1000.0;
        if (seconds < 60)
            return $"{seconds.ToString("0.0", CultureInfo.InvariantCulture)}{UiText.Pick(" sn", "s")}";
        var mins = (int)(seconds / 60);
        var rem = seconds % 60;
        return UiText.IsEn
            ? $"{mins}m {rem.ToString("0", CultureInfo.InvariantCulture)}s"
            : $"{mins} dk {rem.ToString("0", CultureInfo.InvariantCulture)} sn";
    }

    public static string FormatTimestamp(DateTimeOffset timestamp)
    {
        var local = timestamp.ToLocalTime();
        return local.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    }

    public static string FormatTimestamp(string? iso)
    {
        if (string.IsNullOrWhiteSpace(iso)) return "—";
        if (DateTimeOffset.TryParse(iso, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dt))
            return FormatTimestamp(dt);
        return iso;
    }

    public static (string Label, Brush Bg, Brush Border, Brush Fg) GetVerdictVisual(string? verdict)
    {
        var v = (verdict ?? string.Empty).Trim().ToLowerInvariant();
        if (v is "high" or "high-risk" or "high_risk" or "critical" or "suspicious" or "yuksek_risk" or "yüksek risk")
        {
            return (UiText.Pick("Yüksek Risk", "High Risk"),
                BrushOf("#2B1115"), BrushOf("#6B222A"), BrushOf("#FCA5A5"));
        }
        if (v is "review" or "needs-review" or "needs_review" or "warning" or "medium" or "inceleme")
        {
            return (UiText.Pick("İnceleme Gerekli", "Needs Review"),
                BrushOf("#291E0A"), BrushOf("#614312"), BrushOf("#FCD34D"));
        }
        if (v is "low" or "düşük" or "dusuk" or "low-risk" or "low_risk")
        {
            return (UiText.Pick("Düşük Risk", "Low Risk"),
                BrushOf("#161618"), BrushOf("#2C2C30"), BrushOf("#E4E4E7"));
        }
        return (UiText.Pick("Temiz", "Clean"),
            BrushOf("#161618"), BrushOf("#34343A"), BrushOf("#F4F4F5"));
    }

    public static (string Label, Brush Bg, Brush Border, Brush Fg) GetSeverityVisual(string? severity)
    {
        var s = (severity ?? string.Empty).Trim().ToLowerInvariant();
        return s switch
        {
            "critical" or "kritik" => (UiText.Pick("KRİTİK", "CRITICAL"), BrushOf("#361016"), BrushOf("#8C2533"), BrushOf("#FDA4AF")),
            "high" or "yüksek" or "yuksek" => (UiText.Pick("YÜKSEK", "HIGH"), BrushOf("#2B1115"), BrushOf("#6B222A"), BrushOf("#FCA5A5")),
            "medium" or "orta" or "review" or "warning" => (UiText.Pick("ORTA", "MEDIUM"), BrushOf("#291E0A"), BrushOf("#614312"), BrushOf("#FCD34D")),
            "low" or "düşük" or "dusuk" => (UiText.Pick("DÜŞÜK", "LOW"), BrushOf("#161618"), BrushOf("#2C2C30"), BrushOf("#E4E4E7")),
            _ => (UiText.Pick("BİLGİ", "INFO"), BrushOf("#141416"), BrushOf("#2E2E34"), BrushOf("#CBD5E1"))
        };
    }

    public static (string Label, Brush Bg, Brush Border, Brush Fg) GetClassificationVisual(string? classification)
    {
        var c = (classification ?? string.Empty).Trim().ToLowerInvariant();
        return c switch
        {
            "windowsos" or "ossystem" or "os_system" or "windows" => (UiText.Pick("Windows / OS", "Verified Windows OS"), BrushOf("#141416"), BrushOf("#2C2C30"), BrushOf("#94A3B8")),
            "trustedthirdparty" or "trustedvendor" or "trusted_vendor" or "trusted" => (UiText.Pick("Güvenilir 3. Parti", "Trusted 3rd-Party"), BrushOf("#161618"), BrushOf("#34343A"), BrushOf("#F4F4F5")),
            "unsignedsoftware" or "unsigned_software" or "unsigned" => (UiText.Pick("İmzasız", "Unsigned"), BrushOf("#291E0A"), BrushOf("#614312"), BrushOf("#FCD34D")),
            "systemutility" or "system_utility" or "utility" => (UiText.Pick("Sistem Aracı", "System Tool"), BrushOf("#161618"), BrushOf("#2C2C30"), BrushOf("#E4E4E7")),
            "suspicious" or "anomalous" => (UiText.Pick("Şüpheli / Anomali", "Suspicious"), BrushOf("#2B1115"), BrushOf("#6B222A"), BrushOf("#FCA5A5")),
            _ => (UiText.Pick("Bilinmiyor", "Unknown"), BrushOf("#141416"), BrushOf("#2E2E34"), BrushOf("#CBD5E1"))
        };
    }

    public static (string Label, Brush Bg, Brush Border, Brush Fg) GetCollectorStatusVisual(string? status)
    {
        var s = (status ?? string.Empty).Trim().ToLowerInvariant();
        return s switch
        {
            "ok" or "collected" or "complete" or "completed" => (UiText.Pick("Tamam", "OK"), BrushOf("#161618"), BrushOf("#34343A"), BrushOf("#F4F4F5")),
            "absent" or "none" or "empty" => (UiText.Pick("Kayıt Yok", "No Records"), BrushOf("#141416"), BrushOf("#243040"), BrushOf("#94A3B8")),
            "partial" or "degraded" or "limited" => (UiText.Pick("Kısmi", "Partial"), BrushOf("#291E0A"), BrushOf("#614312"), BrushOf("#FCD34D")),
            "skipped" or "unavailable" or "restricted" => (UiText.Pick("Atlandı", "Skipped"), BrushOf("#141416"), BrushOf("#2E2E34"), BrushOf("#94A3B8")),
            _ => (UiText.Pick("Hata", "Error"), BrushOf("#2B1115"), BrushOf("#6B222A"), BrushOf("#FCA5A5"))
        };
    }

    private static SolidColorBrush BrushOf(string hex)
    {
        var brush = (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
        brush.Freeze();
        return brush;
    }
}
