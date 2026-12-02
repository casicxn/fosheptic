using Fosheptic.Scanner.Analysis;
using Fosheptic.Wire;

namespace Fosheptic.Tests;

public sealed class UsbForensicsTests
{
    [Fact]
    public void ParseVidPid_decodes_known_vendors_suspicious_hid_and_dma_bridges()
    {
        var kingston = UsbForensics.ParseVidPid("VID_0951&PID_1666");
        Assert.NotNull(kingston);
        Assert.Equal("0951", kingston!.Vid);
        Assert.Equal("1666", kingston.Pid);
        Assert.True(kingston.IsKnownVendor);
        Assert.Contains("Kingston", kingston.Vendor);
        Assert.False(kingston.IsSuspiciousHid);
        Assert.False(kingston.IsDmaBridge);

        var arduino = UsbForensics.ParseVidPid("VID_2341 PID_8036");
        Assert.NotNull(arduino);
        Assert.True(arduino!.IsKnownVendor);
        Assert.True(arduino.IsSuspiciousHid);

        var ftdi = UsbForensics.ParseVidPid("0403:601F");
        Assert.NotNull(ftdi);
        Assert.True(ftdi!.IsSuspiciousHid);
        Assert.True(ftdi.IsDmaBridge);

        var unknown = UsbForensics.ParseVidPid("VID_DEAD&PID_BEEF");
        Assert.NotNull(unknown);
        Assert.False(unknown!.IsKnownVendor);

        Assert.Null(UsbForensics.ParseVidPid("not-a-vid-pid"));
        Assert.True(UsbForensics.VendorDictionary.Count >= 40);
    }

    [Fact]
    public void Analyze_extracts_usb_devices_external_activity_and_setup_installs()
    {
        var past = DateTimeOffset.UtcNow.AddMinutes(-10);
        var now = DateTimeOffset.UtcNow;
        var report = new ScanReport(2, Scope.Version, past, now,
        [
            new("windows-usb-history", "collected", "usb-device")
            {
                Name = "VID_0951 PID_1666",
                Provenance = "windows-usb-registry",
                ObservedAt = past,
                FullPath = "Kingston DataTraveler 3.0"
            },
            new("usb-file-activity", "collected", "usb-recent-link")
            {
                Name = "loader.exe",
                Provenance = "windows-recent-lnk",
                LocationClass = "drive-E",
                FullPath = @"E:\Tools\loader.exe",
                ObservedAt = past
            },
            new("usb-file-activity", "collected", "usb-storage-install")
            {
                Name = "USBSTOR",
                Provenance = "windows-setupapi-log",
                ObservedAt = past
            },
            new("windows-bam-dam", "collected", "execution-record")
            {
                Name = "runner.exe",
                Provenance = "windows-bam-registry",
                FullPath = @"E:\runner.exe",
                ObservedAt = past
            }
        ])
        {
            Findings = [],
            Collectors = Scope.ExtendedCollectors.Select(id => new CollectorResult(id, "collected", 1, null)).ToArray()
        };

        var usb = UsbForensics.Analyze(report);
        Assert.Single(usb.Devices);
        Assert.Contains("Kingston", usb.Devices[0].Vendor);
        Assert.Contains("E", usb.VerifiedDrives);
        Assert.NotEmpty(usb.ExternalActivity);
        Assert.Single(usb.SetupInstalls);

        var foundDevices = UsbForensics.SearchDevices(usb, "Kingston", fuzzy: false);
        Assert.Single(foundDevices);

        var foundActivity = UsbForensics.SearchExternalActivity(usb, "loader", fuzzy: false);
        Assert.NotEmpty(foundActivity);
    }
}
