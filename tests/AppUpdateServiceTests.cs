using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using Fosheptic.Scanner.Storage;
using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Tests;

public sealed class AppUpdateServiceTests
{
    [Fact]
    public void AppSettings_CheckUpdatesOnStartup_defaults_to_false()
    {
        var settings = new AppSettingsData();
        Assert.False(settings.CheckUpdatesOnStartup);
    }

    [Theory]
    [InlineData("1.0.0", "1.0.0", 0)]
    [InlineData("v1.0.0", "1.0.0", 0)]
    [InlineData("1.0", "1.0.0", 0)]
    [InlineData("1.0.0", "1.0.1", -1)]
    [InlineData("1.0.1", "1.0.0", 1)]
    [InlineData("1.2.0", "1.10.0", -1)]
    [InlineData("1.0.1-beta.1", "1.0.1", -1)]
    [InlineData("1.0.1", "1.0.1-rc.1", 1)]
    [InlineData("v2.0.0", "1.9.9", 1)]
    public void CompareVersions_handles_semver_and_v_prefix(string left, string right, int expectedSign)
    {
        var result = AppUpdateService.CompareVersions(left, right);
        Assert.Equal(expectedSign, Math.Sign(result));
    }

    [Fact]
    public void IsUpdateAvailable_detects_newer_tag_only()
    {
        Assert.True(AppUpdateService.IsUpdateAvailable("1.0.0", "v1.0.1"));
        Assert.False(AppUpdateService.IsUpdateAvailable("1.0.0", "v1.0.0"));
        Assert.False(AppUpdateService.IsUpdateAvailable("1.1.0", "v1.0.9"));
        Assert.False(AppUpdateService.IsUpdateAvailable("1.0.0", "invalid"));
    }

    [Fact]
    public void ParseSha256Sums_parses_standard_and_binary_entries_and_ignores_invalid_lines()
    {
        var hashA = new string('a', 64);
        var hashB = new string('B', 64);
        var content = $"""
            # Release checksums
            {hashA}  Fosheptic-Setup-1.0.1.exe
            {hashB} *./Other-File.zip
            not-a-valid-hash  Bad.exe

            short  TooShort.exe
            """;

        var sums = AppUpdateService.ParseSha256Sums(content);

        Assert.Equal(2, sums.Count);
        Assert.Equal(hashA, sums["fosheptic-setup-1.0.1.exe"]);
        Assert.Equal(new string('b', 64), sums["Other-File.zip"]);
        Assert.False(sums.ContainsKey("Bad.exe"));
    }

    [Theory]
    [InlineData("https://api.github.com/repos/casicxn/fosheptic/releases/latest", true)]
    [InlineData("https://github.com/casicxn/fosheptic/releases/download/v1.0.1/Fosheptic-Setup-1.0.1.exe", true)]
    [InlineData("https://objects.githubusercontent.com/github-production-release-asset-2e65be/123", true)]
    [InlineData("https://release-assets.githubusercontent.com/github-production-release-asset/123/SHA256SUMS.txt", true)]
    [InlineData("https://github-releases.githubusercontent.com/123/Fosheptic-Setup-1.0.3.exe", true)]
    [InlineData("http://api.github.com/repos/casicxn/fosheptic/releases/latest", false)]
    [InlineData("http://github.com/casicxn/fosheptic/releases/latest", false)]
    [InlineData("https://evil.com/Fosheptic-Setup-1.0.1.exe", false)]
    [InlineData("https://evil.github.com/Fosheptic-Setup-1.0.1.exe", false)]
    [InlineData("https://github.com:8443/casicxn/fosheptic", false)]
    [InlineData("https://user:pass@github.com/casicxn/fosheptic", false)]
    [InlineData("file:///C:/temp/Fosheptic-Setup-1.0.1.exe", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsAllowedUpdateUri_enforces_https_and_strict_host_allowlist(string? url, bool expected)
    {
        Assert.Equal(expected, AppUpdateService.IsAllowedUpdateUri(url));
    }

    [Fact]
    public void VerifyFileSha256_passes_on_match_and_deletes_file_on_mismatch()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FoshepticUpdateVerify-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var payload = Encoding.UTF8.GetBytes("fosheptic-installer-test-payload");
            var expectedHash = Convert.ToHexStringLower(SHA256.HashData(payload));

            var validFile = Path.Combine(tempDir, "Fosheptic-Setup-1.0.1.exe");
            File.WriteAllBytes(validFile, payload);

            Assert.True(AppUpdateService.VerifyFileSha256(validFile, expectedHash.ToUpperInvariant(), out var actualValid));
            Assert.Equal(expectedHash, actualValid);
            Assert.True(File.Exists(validFile));

            var tamperedFile = Path.Combine(tempDir, "Fosheptic-Setup-1.0.1-tampered.exe");
            File.WriteAllBytes(tamperedFile, Encoding.UTF8.GetBytes("tampered-payload"));

            Assert.False(AppUpdateService.VerifyFileSha256(tamperedFile, expectedHash, out var actualTampered));
            Assert.NotEqual(expectedHash, actualTampered);
            Assert.False(File.Exists(tamperedFile));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void ParseReleaseJson_extracts_installer_and_checksum_assets()
    {
        const string json = """
            {
              "tag_name": "v1.0.1",
              "name": "Fosheptic 1.0.1",
              "html_url": "https://github.com/casicxn/fosheptic/releases/tag/v1.0.1",
              "body": "Bug fixes",
              "draft": false,
              "prerelease": false,
              "published_at": "2026-12-01T12:00:00Z",
              "assets": [
                {
                  "name": "Fosheptic-Setup-1.0.1.exe",
                  "size": 12345678,
                  "browser_download_url": "https://github.com/casicxn/fosheptic/releases/download/v1.0.1/Fosheptic-Setup-1.0.1.exe"
                },
                {
                  "name": "SHA256SUMS.txt",
                  "size": 128,
                  "browser_download_url": "https://github.com/casicxn/fosheptic/releases/download/v1.0.1/SHA256SUMS.txt"
                }
              ]
            }
            """;

        var release = AppUpdateService.ParseReleaseJson(json, out var error);

        Assert.Null(error);
        Assert.NotNull(release);
        Assert.Equal("v1.0.1", release.TagName);
        Assert.Equal("1.0.1", release.Version);
        Assert.Equal("Fosheptic-Setup-1.0.1.exe", release.InstallerAsset.Name);
        Assert.Equal("SHA256SUMS.txt", release.ChecksumAsset.Name);
    }

    [Fact]
    public void ParseReleaseJson_rejects_untrusted_asset_host_and_prerelease()
    {
        const string untrustedAssetJson = """
            {
              "tag_name": "v1.0.1",
              "draft": false,
              "prerelease": false,
              "assets": [
                {
                  "name": "Fosheptic-Setup-1.0.1.exe",
                  "size": 100,
                  "browser_download_url": "https://evil.com/Fosheptic-Setup-1.0.1.exe"
                },
                {
                  "name": "SHA256SUMS.txt",
                  "size": 100,
                  "browser_download_url": "https://github.com/casicxn/fosheptic/releases/download/v1.0.1/SHA256SUMS.txt"
                }
              ]
            }
            """;

        Assert.Null(AppUpdateService.ParseReleaseJson(untrustedAssetJson, out var hostError));
        Assert.NotNull(hostError);

        const string prereleaseJson = """
            {
              "tag_name": "v1.0.1-rc.1",
              "draft": false,
              "prerelease": true,
              "assets": []
            }
            """;

        Assert.Null(AppUpdateService.ParseReleaseJson(prereleaseJson, out var preError));
        Assert.NotNull(preError);
    }

    [Fact]
    public async Task CheckForUpdatesAsync_and_DownloadAndVerifyAsync_verify_hash_and_follow_allowlisted_redirects()
    {
        var installerBytes = Encoding.UTF8.GetBytes("fake-inno-installer-binary-content");
        var installerHash = Convert.ToHexStringLower(SHA256.HashData(installerBytes));
        var sumsText = $"{installerHash}  Fosheptic-Setup-1.0.1.exe\n";

        var releaseJson = """
            {
              "tag_name": "v1.0.1",
              "name": "Fosheptic 1.0.1",
              "draft": false,
              "prerelease": false,
              "assets": [
                {
                  "name": "Fosheptic-Setup-1.0.1.exe",
                  "size": 34,
                  "browser_download_url": "https://github.com/casicxn/fosheptic/releases/download/v1.0.1/Fosheptic-Setup-1.0.1.exe"
                },
                {
                  "name": "SHA256SUMS.txt",
                  "size": 96,
                  "browser_download_url": "https://github.com/casicxn/fosheptic/releases/download/v1.0.1/SHA256SUMS.txt"
                }
              ]
            }
            """;

        string? capturedUserAgent = null;
        var handler = new StubHttpMessageHandler(req =>
        {
            capturedUserAgent = req.Headers.UserAgent.ToString();
            var url = req.RequestUri!.ToString();

            if (url == AppUpdateService.LatestReleaseApiUrl)
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(releaseJson, Encoding.UTF8, "application/json")
                };
            }

            if (url == "https://github.com/casicxn/fosheptic/releases/download/v1.0.1/SHA256SUMS.txt")
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(sumsText, Encoding.UTF8, "text/plain")
                };
            }

            if (url == "https://github.com/casicxn/fosheptic/releases/download/v1.0.1/Fosheptic-Setup-1.0.1.exe")
            {
                var redirect = new HttpResponseMessage(HttpStatusCode.Found);
                redirect.Headers.Location = new Uri("https://objects.githubusercontent.com/assets/Fosheptic-Setup-1.0.1.exe");
                return redirect;
            }

            if (url == "https://objects.githubusercontent.com/assets/Fosheptic-Setup-1.0.1.exe")
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(installerBytes)
                };
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var client = new HttpClient(handler);
        using var service = new AppUpdateService(client);

        var check = await service.CheckForUpdatesAsync(new Version(1, 0, 0), TestContext.Current.CancellationToken);
        Assert.True(check.Success);
        Assert.True(check.UpdateAvailable);
        Assert.NotNull(check.LatestRelease);
        Assert.Equal(AppUpdateService.UserAgent, capturedUserAgent);

        var tempDir = Path.Combine(Path.GetTempPath(), "FoshepticUpdateTest-" + Guid.NewGuid().ToString("N"));
        try
        {
            var progressReports = new List<double>();
            var progress = new SynchronousProgress(progressReports.Add);

            var download = await service.DownloadAndVerifyAsync(
                check.LatestRelease!,
                progress,
                tempDir,
                TestContext.Current.CancellationToken);

            Assert.True(download.Success);
            Assert.NotNull(download.FilePath);
            Assert.True(File.Exists(download.FilePath));
            Assert.Equal(installerHash, download.ExpectedSha256);
            Assert.Equal(installerHash, download.ActualSha256);
            Assert.Contains(1.0, progressReports);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task DownloadAndVerifyAsync_deletes_file_and_fails_when_sha256_mismatches()
    {
        var expectedHash = new string('f', 64);
        var sumsText = $"{expectedHash}  Fosheptic-Setup-1.0.1.exe\n";
        var release = new UpdateReleaseInfo(
            TagName: "v1.0.1",
            Version: "1.0.1",
            ReleaseName: "Fosheptic 1.0.1",
            HtmlUrl: "https://github.com/casicxn/fosheptic/releases/tag/v1.0.1",
            Body: null,
            PublishedAt: null,
            InstallerAsset: new UpdateAssetInfo(
                "Fosheptic-Setup-1.0.1.exe",
                "https://github.com/casicxn/fosheptic/releases/download/v1.0.1/Fosheptic-Setup-1.0.1.exe",
                16),
            ChecksumAsset: new UpdateAssetInfo(
                "SHA256SUMS.txt",
                "https://github.com/casicxn/fosheptic/releases/download/v1.0.1/SHA256SUMS.txt",
                90));

        var handler = new StubHttpMessageHandler(req =>
        {
            var url = req.RequestUri!.ToString();
            if (url.EndsWith("SHA256SUMS.txt", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(sumsText, Encoding.UTF8, "text/plain")
                };
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(Encoding.UTF8.GetBytes("corrupted-binary"))
            };
        });

        using var client = new HttpClient(handler);
        using var service = new AppUpdateService(client);

        var tempDir = Path.Combine(Path.GetTempPath(), "FoshepticUpdateMismatch-" + Guid.NewGuid().ToString("N"));
        try
        {
            var result = await service.DownloadAndVerifyAsync(
                release,
                destinationDirectory: tempDir,
                cancellationToken: TestContext.Current.CancellationToken);

            Assert.False(result.Success);
            Assert.Null(result.FilePath);
            Assert.Equal(expectedHash, result.ExpectedSha256);
            Assert.NotNull(result.ActualSha256);
            Assert.False(File.Exists(Path.Combine(tempDir, "Fosheptic-Setup-1.0.1.exe")));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    private sealed class SynchronousProgress(Action<double> report) : IProgress<double>
    {
        public void Report(double value) => report(value);
    }
}
