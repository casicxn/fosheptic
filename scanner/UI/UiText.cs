namespace Fosheptic.Scanner.UI;

internal static class UiText
{
    internal static string Lang { get; set; } = "en";

    internal static bool IsEn => string.Equals(Lang, "en", StringComparison.OrdinalIgnoreCase);

    internal static bool IsTurkish
    {
        get => !IsEn;
        set => Lang = value ? "tr" : "en";
    }

    internal static string Pick(string tr, string en) => IsEn ? en : tr;
}
