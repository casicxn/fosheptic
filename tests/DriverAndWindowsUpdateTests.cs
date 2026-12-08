using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Tests;

public sealed class DriverAndWindowsUpdateTests
{
    [Fact]
    public void GetOfficialVendorUrl_maps_known_vendors_and_falls_back_to_windows_optional_updates()
    {
        Assert.Contains("nvidia.com", DriverAndWindowsUpdateService.GetOfficialVendorUrl("NVIDIA", "NVIDIA GeForce RTX 4070"), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("amd.com", DriverAndWindowsUpdateService.GetOfficialVendorUrl("Advanced Micro Devices, Inc.", "AMD Radeon RX 7800 XT"), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("intel.com", DriverAndWindowsUpdateService.GetOfficialVendorUrl("Intel Corporation", "Intel(R) Wi-Fi 6E AX211"), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("realtek.com", DriverAndWindowsUpdateService.GetOfficialVendorUrl("Realtek", "Realtek PCIe GbE Family Controller"), StringComparison.OrdinalIgnoreCase);

        var fallback = DriverAndWindowsUpdateService.GetOfficialVendorUrl("Contoso Hardware", "Generic Custom Device");
        Assert.Equal(DriverAndWindowsUpdateService.FallbackWindowsOptionalUpdatesUrl, fallback);
    }

    [Fact]
    public void ParseWmiDriverDate_flags_drivers_older_than_180_days_and_handles_recent_or_invalid()
    {
        var referenceNow = new DateTimeOffset(2026, 12, 8, 0, 0, 0, TimeSpan.Zero);

        // 2025-01-15 -> > 180 days old
        var oldParsed = DriverAndWindowsUpdateService.ParseWmiDriverDate("20250115000000.000000+000", referenceNow);
        Assert.Equal("2025-01-15", oldParsed.DateText);
        Assert.True(oldParsed.AgeDays > 180);
        Assert.True(oldParsed.IsOutdated);

        // 2026-10-01 -> < 180 days old
        var recentParsed = DriverAndWindowsUpdateService.ParseWmiDriverDate("20261001000000.000000+000", referenceNow);
        Assert.Equal("2026-10-01", recentParsed.DateText);
        Assert.InRange(recentParsed.AgeDays, 0, 180);
        Assert.False(recentParsed.IsOutdated);

        // Invalid/empty
        var unknown = DriverAndWindowsUpdateService.ParseWmiDriverDate(null, referenceNow);
        Assert.Equal("Unknown", unknown.DateText);
        Assert.False(unknown.IsOutdated);
    }

    [Fact]
    public void OfficialUrlValidation_allows_https_and_ms_settings_and_rejects_unsafe_schemes()
    {
        Assert.True(DriverAndWindowsUpdateService.IsAllowedOfficialUrl("https://www.nvidia.com/Download/index.aspx"));
        Assert.True(DriverAndWindowsUpdateService.IsAllowedOfficialUrl("ms-settings:windowsupdate-optionalupdates"));

        Assert.False(DriverAndWindowsUpdateService.IsAllowedOfficialUrl("file:///C:/Windows/System32/cmd.exe"));
        Assert.False(DriverAndWindowsUpdateService.IsAllowedOfficialUrl("javascript:alert(1)"));
        Assert.False(DriverAndWindowsUpdateService.IsAllowedOfficialUrl("http://example.com"));
        Assert.False(DriverAndWindowsUpdateService.IsAllowedOfficialUrl(""));
        Assert.False(DriverAndWindowsUpdateService.IsAllowedOfficialUrl("   "));

        Assert.False(DriverAndWindowsUpdateService.OpenOfficialUrl("file:///C:/Windows/System32/cmd.exe"));
        Assert.False(DriverAndWindowsUpdateService.OpenOfficialUrl("javascript:alert(1)"));
    }
}
