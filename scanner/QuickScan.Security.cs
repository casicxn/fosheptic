using System.Globalization;
using System.Runtime.InteropServices;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    private static Task<Collection> WindowsSecurityEvidence(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var records = new List<Evidence>
        {
            new("windows-security", "collected", Environment.OSVersion.Version.Build.ToString(CultureInfo.InvariantCulture))
            {
                Name = "os-build", Provenance = "windows-os-version-api", ObservedAt = DateTimeOffset.UtcNow
            }
        };

        try
        {
            const uint antivirusProvider = 0x4;
            var result = WscGetSecurityProviderHealth(antivirusProvider, out var providerHealth);
            if (result != 0 || providerHealth > 3)
                return Task.FromResult(new Collection("limited", records, "security_center_unavailable"));
            records.Add(new("windows-security", "collected", providerHealth switch
            {
                0 => "good", 1 => "not-monitored", 2 => "poor", _ => "snoozed"
            })
            {
                Name = "antivirus-provider-health", Provenance = "windows-security-center-api",
                ObservedAt = DateTimeOffset.UtcNow
            });
            return Task.FromResult(new Collection("collected", records));
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
            return Task.FromResult(new Collection("limited", records, "security_center_unavailable"));
        }
    }

    [DllImport("wscapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WscGetSecurityProviderHealth(uint providers, out uint health);
}
