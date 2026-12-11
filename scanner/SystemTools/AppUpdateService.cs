using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;

namespace Fosheptic.Scanner.SystemTools;

public sealed record UpdateAssetInfo(
    string Name,
    string DownloadUrl,
    long SizeBytes);

public sealed record UpdateReleaseInfo(
    string TagName,
    string Version,
    string? ReleaseName,
    string? HtmlUrl,
    string? Body,
    DateTimeOffset? PublishedAt,
    UpdateAssetInfo InstallerAsset,
    UpdateAssetInfo ChecksumAsset);

public sealed record UpdateCheckResult(
    bool Success,
    bool UpdateAvailable,
    string CurrentVersion,
    UpdateReleaseInfo? LatestRelease,
    string? ErrorMessage);

public sealed record UpdateDownloadResult(
    bool Success,
    string? FilePath,
    string? ExpectedSha256,
    string? ActualSha256,
    string? ErrorMessage);

/// <summary>
/// On-demand GitHub Releases updater for Fosheptic.
/// Enforces HTTPS + strict host allowlist and mandatory SHA-256 verification before launching Inno Setup.
/// </summary>
public sealed class AppUpdateService : IDisposable
{
    public const string LatestReleaseApiUrl = "https://api.github.com/repos/casicxn/fosheptic/releases/latest";
    public const string UserAgent = "Fosheptic-Updater/1.0";
    public const string InnoSilentArguments = "/SILENT /CLOSEAPPLICATIONS /RESTARTAPPLICATIONS /NORESTART";

    private const int MaxRedirects = 5;
    private const int DownloadBufferSize = 81920;

    private static readonly HashSet<string> AllowedHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com"
    };

    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;

    public AppUpdateService()
        : this(CreateDefaultHttpClient(), ownsHttpClient: true)
    {
    }

    public AppUpdateService(HttpClient httpClient)
        : this(httpClient ?? throw new ArgumentNullException(nameof(httpClient)), ownsHttpClient: false)
    {
    }

    private AppUpdateService(HttpClient httpClient, bool ownsHttpClient)
    {
        _httpClient = httpClient;
        _ownsHttpClient = ownsHttpClient;
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }

    public static string GetDefaultDownloadDirectory() =>
        Path.Combine(Path.GetTempPath(), "Fosheptic-Update");

    public static Version GetCurrentVersion()
    {
        var version = Assembly.GetEntryAssembly()?.GetName().Version
            ?? typeof(AppUpdateService).Assembly.GetName().Version
            ?? new Version(1, 0, 0);
        return NormalizeVersion(version);
    }

    public static bool IsAllowedUpdateUri(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return false;
        }

        return Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri) && IsAllowedUpdateUri(uri);
    }

    public static bool IsAllowedUpdateUri(Uri? uri)
    {
        if (uri is null || !uri.IsAbsoluteUri)
        {
            return false;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!uri.IsDefaultPort || !string.IsNullOrEmpty(uri.UserInfo))
        {
            return false;
        }

        return AllowedHosts.Contains(uri.Host);
    }

    public static bool TryParseVersion(string? versionText, out Version? version)
    {
        version = null;
        if (string.IsNullOrWhiteSpace(versionText))
        {
            return false;
        }

        var cleaned = versionText.Trim().TrimStart('v', 'V');
        var separatorIndex = cleaned.IndexOfAny(['-', '+']);
        if (separatorIndex >= 0)
        {
            cleaned = cleaned[..separatorIndex];
        }

        if (!Version.TryParse(cleaned, out var parsed))
        {
            return false;
        }

        version = NormalizeVersion(parsed);
        return true;
    }

    /// <summary>
    /// Compares two semantic version strings (ignoring leading 'v' and pre-release/build suffixes).
    /// Returns &lt; 0 if left &lt; right, 0 if equal, &gt; 0 if left &gt; right.
    /// </summary>
    public static int CompareVersions(string? left, string? right)
    {
        if (!TryParseVersion(left, out var leftVersion) || leftVersion is null)
        {
            throw new ArgumentException("Invalid version string.", nameof(left));
        }

        if (!TryParseVersion(right, out var rightVersion) || rightVersion is null)
        {
            throw new ArgumentException("Invalid version string.", nameof(right));
        }

        var cmp = leftVersion.CompareTo(rightVersion);
        if (cmp != 0)
        {
            return cmp;
        }

        // If numeric cores match, a pre-release tag (e.g. 1.0.1-beta) is older than a stable release (1.0.1).
        var leftPre = HasPreReleaseSuffix(left);
        var rightPre = HasPreReleaseSuffix(right);
        return (leftPre, rightPre) switch
        {
            (true, false) => -1,
            (false, true) => 1,
            _ => 0
        };
    }

    public static bool IsUpdateAvailable(string? currentVersion, string? latestTag)
    {
        if (!TryParseVersion(currentVersion, out _) || !TryParseVersion(latestTag, out _))
        {
            return false;
        }

        return CompareVersions(currentVersion, latestTag) < 0;
    }

    public static IReadOnlyDictionary<string, string> ParseSha256Sums(string content)
    {
        var sums = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(content))
        {
            return sums;
        }

        using var reader = new StringReader(content);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            {
                continue;
            }

            var firstSpace = trimmed.IndexOfAny([' ', '\t']);
            if (firstSpace <= 0)
            {
                continue;
            }

            var hash = trimmed[..firstSpace].Trim();
            if (!IsValidSha256Hex(hash))
            {
                continue;
            }

            var fileName = trimmed[(firstSpace + 1)..].Trim();
            if (fileName.StartsWith('*'))
            {
                fileName = fileName[1..].Trim();
            }

            if (fileName.StartsWith("./", StringComparison.Ordinal))
            {
                fileName = fileName[2..];
            }

            fileName = Path.GetFileName(fileName);
            if (!string.IsNullOrWhiteSpace(fileName))
            {
                sums[fileName] = hash.ToLowerInvariant();
            }
        }

        return sums;
    }

    public static UpdateReleaseInfo? ParseReleaseJson(string json, out string? errorMessage)
    {
        errorMessage = null;
        if (string.IsNullOrWhiteSpace(json))
        {
            errorMessage = "Release JSON payload is empty.";
            return null;
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                errorMessage = "Release JSON root must be an object.";
                return null;
            }

            if (TryGetBool(root, "draft") || TryGetBool(root, "prerelease"))
            {
                errorMessage = "Latest release is marked as draft or prerelease.";
                return null;
            }

            var tagName = TryGetString(root, "tag_name");
            if (string.IsNullOrWhiteSpace(tagName) || !TryParseVersion(tagName, out var parsedVersion) || parsedVersion is null)
            {
                errorMessage = "Release JSON is missing a valid tag_name.";
                return null;
            }

            var htmlUrl = TryGetString(root, "html_url");
            if (!string.IsNullOrWhiteSpace(htmlUrl) && !IsAllowedUpdateUri(htmlUrl))
            {
                htmlUrl = null;
            }

            DateTimeOffset? publishedAt = null;
            var publishedText = TryGetString(root, "published_at");
            if (!string.IsNullOrWhiteSpace(publishedText) && DateTimeOffset.TryParse(publishedText, out var parsedDate))
            {
                publishedAt = parsedDate;
            }

            if (!root.TryGetProperty("assets", out var assetsElement) || assetsElement.ValueKind != JsonValueKind.Array)
            {
                errorMessage = "Release JSON does not contain an assets array.";
                return null;
            }

            UpdateAssetInfo? installerAsset = null;
            UpdateAssetInfo? checksumAsset = null;

            foreach (var asset in assetsElement.EnumerateArray())
            {
                var name = TryGetString(asset, "name");
                var downloadUrl = TryGetString(asset, "browser_download_url");
                var size = asset.TryGetProperty("size", out var sizeProp) && sizeProp.TryGetInt64(out var sizeVal)
                    ? sizeVal
                    : 0L;

                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(downloadUrl))
                {
                    continue;
                }

                if (!IsAllowedUpdateUri(downloadUrl))
                {
                    continue;
                }

                var safeName = Path.GetFileName(name);
                if (installerAsset is null
                    && safeName.StartsWith("Fosheptic-Setup-", StringComparison.OrdinalIgnoreCase)
                    && safeName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    installerAsset = new UpdateAssetInfo(safeName, downloadUrl, size);
                }
                else if (checksumAsset is null
                    && string.Equals(safeName, "SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                {
                    checksumAsset = new UpdateAssetInfo(safeName, downloadUrl, size);
                }
            }

            if (installerAsset is null)
            {
                errorMessage = "Release does not contain a valid Fosheptic-Setup-*.exe asset from an allowed host.";
                return null;
            }

            if (checksumAsset is null)
            {
                errorMessage = "Release does not contain a valid SHA256SUMS.txt asset from an allowed host.";
                return null;
            }

            return new UpdateReleaseInfo(
                TagName: tagName.Trim(),
                Version: parsedVersion.ToString(3),
                ReleaseName: TryGetString(root, "name"),
                HtmlUrl: htmlUrl,
                Body: TryGetString(root, "body"),
                PublishedAt: publishedAt,
                InstallerAsset: installerAsset,
                ChecksumAsset: checksumAsset);
        }
        catch (JsonException ex)
        {
            errorMessage = $"Failed to parse release JSON: {ex.Message}";
            return null;
        }
    }

    public static bool VerifyFileSha256(
        string filePath,
        string expectedSha256,
        out string actualSha256,
        bool deleteOnMismatch = true)
    {
        actualSha256 = string.Empty;
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath) || !IsValidSha256Hex(expectedSha256))
        {
            return false;
        }

        using (var stream = File.OpenRead(filePath))
        {
            var hashBytes = SHA256.HashData(stream);
            actualSha256 = Convert.ToHexStringLower(hashBytes);
        }

        var normalizedExpected = expectedSha256.Trim().ToLowerInvariant();
        var matches = CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.ASCII.GetBytes(actualSha256),
            System.Text.Encoding.ASCII.GetBytes(normalizedExpected));

        if (!matches && deleteOnMismatch)
        {
            TryDeleteFile(filePath);
        }

        return matches;
    }

    public static bool LaunchVerifiedInstaller(string installerPath, string expectedSha256, out string? errorMessage)
    {
        errorMessage = null;
        if (string.IsNullOrWhiteSpace(installerPath))
        {
            errorMessage = "Installer path is required.";
            return false;
        }

        var fullPath = Path.GetFullPath(installerPath);
        var fileName = Path.GetFileName(fullPath);
        if (!fileName.StartsWith("Fosheptic-Setup-", StringComparison.OrdinalIgnoreCase)
            || !fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            errorMessage = "Installer filename does not match Fosheptic-Setup-*.exe.";
            return false;
        }

        if (!VerifyFileSha256(fullPath, expectedSha256, out _, deleteOnMismatch: true))
        {
            errorMessage = "Installer SHA-256 verification failed before launch; file deleted.";
            return false;
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = fullPath,
            Arguments = InnoSilentArguments,
            UseShellExecute = false,
            CreateNoWindow = false
        };

        var process = Process.Start(startInfo);
        if (process is null)
        {
            errorMessage = "Failed to start installer process.";
            return false;
        }

        return true;
    }

    public async Task<UpdateCheckResult> CheckForUpdatesAsync(
        Version? currentVersion = null,
        CancellationToken cancellationToken = default)
    {
        var current = NormalizeVersion(currentVersion ?? GetCurrentVersion());
        var currentString = current.ToString(3);

        try
        {
            using var response = await SendAllowlistedGetAsync(
                LatestReleaseApiUrl,
                acceptHeader: "application/vnd.github+json",
                HttpCompletionOption.ResponseContentRead,
                cancellationToken).ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return new UpdateCheckResult(
                    Success: false,
                    UpdateAvailable: false,
                    CurrentVersion: currentString,
                    LatestRelease: null,
                    ErrorMessage: $"GitHub API returned HTTP {(int)response.StatusCode} ({response.ReasonPhrase}).");
            }

            var json = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            var release = ParseReleaseJson(json, out var parseError);
            if (release is null)
            {
                return new UpdateCheckResult(
                    Success: false,
                    UpdateAvailable: false,
                    CurrentVersion: currentString,
                    LatestRelease: null,
                    ErrorMessage: parseError ?? "Unable to parse release metadata.");
            }

            var updateAvailable = IsUpdateAvailable(currentString, release.TagName);
            return new UpdateCheckResult(
                Success: true,
                UpdateAvailable: updateAvailable,
                CurrentVersion: currentString,
                LatestRelease: release,
                ErrorMessage: null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            return new UpdateCheckResult(
                Success: false,
                UpdateAvailable: false,
                CurrentVersion: currentString,
                LatestRelease: null,
                ErrorMessage: ex.Message);
        }
    }

    public async Task<UpdateDownloadResult> DownloadAndVerifyAsync(
        UpdateReleaseInfo release,
        IProgress<double>? progress = null,
        string? destinationDirectory = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(release);

        if (!IsAllowedUpdateUri(release.ChecksumAsset.DownloadUrl)
            || !IsAllowedUpdateUri(release.InstallerAsset.DownloadUrl))
        {
            return new UpdateDownloadResult(
                Success: false,
                FilePath: null,
                ExpectedSha256: null,
                ActualSha256: null,
                ErrorMessage: "Release asset URL is not on the HTTPS allowlist.");
        }

        var safeInstallerName = Path.GetFileName(release.InstallerAsset.Name);
        if (string.IsNullOrWhiteSpace(safeInstallerName)
            || !safeInstallerName.StartsWith("Fosheptic-Setup-", StringComparison.OrdinalIgnoreCase)
            || !safeInstallerName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            return new UpdateDownloadResult(
                Success: false,
                FilePath: null,
                ExpectedSha256: null,
                ActualSha256: null,
                ErrorMessage: "Invalid installer asset filename.");
        }

        string expectedSha256;
        try
        {
            using var sumsResponse = await SendAllowlistedGetAsync(
                release.ChecksumAsset.DownloadUrl,
                acceptHeader: null,
                HttpCompletionOption.ResponseContentRead,
                cancellationToken).ConfigureAwait(false);

            if (!sumsResponse.IsSuccessStatusCode)
            {
                return new UpdateDownloadResult(
                    Success: false,
                    FilePath: null,
                    ExpectedSha256: null,
                    ActualSha256: null,
                    ErrorMessage: $"Failed to download SHA256SUMS.txt (HTTP {(int)sumsResponse.StatusCode}).");
            }

            var sumsContent = await sumsResponse.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            var sums = ParseSha256Sums(sumsContent);
            if (!sums.TryGetValue(safeInstallerName, out var foundHash))
            {
                return new UpdateDownloadResult(
                    Success: false,
                    FilePath: null,
                    ExpectedSha256: null,
                    ActualSha256: null,
                    ErrorMessage: $"SHA256SUMS.txt does not contain an entry for '{safeInstallerName}'.");
            }

            expectedSha256 = foundHash;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            return new UpdateDownloadResult(
                Success: false,
                FilePath: null,
                ExpectedSha256: null,
                ActualSha256: null,
                ErrorMessage: $"Failed to fetch checksums: {ex.Message}");
        }

        var targetDir = string.IsNullOrWhiteSpace(destinationDirectory)
            ? GetDefaultDownloadDirectory()
            : destinationDirectory;
        Directory.CreateDirectory(targetDir);

        var targetPath = Path.Combine(targetDir, safeInstallerName);
        TryDeleteFile(targetPath);

        try
        {
            using var installerResponse = await SendAllowlistedGetAsync(
                release.InstallerAsset.DownloadUrl,
                acceptHeader: null,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken).ConfigureAwait(false);

            if (!installerResponse.IsSuccessStatusCode)
            {
                return new UpdateDownloadResult(
                    Success: false,
                    FilePath: null,
                    ExpectedSha256: expectedSha256,
                    ActualSha256: null,
                    ErrorMessage: $"Failed to download installer (HTTP {(int)installerResponse.StatusCode}).");
            }

            var totalBytes = installerResponse.Content.Headers.ContentLength
                ?? (release.InstallerAsset.SizeBytes > 0 ? release.InstallerAsset.SizeBytes : (long?)null);

            progress?.Report(0.0);

            await using (var remoteStream = await installerResponse.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false))
            await using (var fileStream = new FileStream(targetPath, FileMode.Create, FileAccess.Write, FileShare.None, DownloadBufferSize, useAsync: true))
            {
                var buffer = new byte[DownloadBufferSize];
                long totalRead = 0;
                int bytesRead;
                while ((bytesRead = await remoteStream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                {
                    await fileStream.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
                    totalRead += bytesRead;
                    if (totalBytes is > 0)
                    {
                        progress?.Report(Math.Clamp((double)totalRead / totalBytes.Value, 0.0, 1.0));
                    }
                }
            }

            progress?.Report(1.0);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or InvalidOperationException)
        {
            TryDeleteFile(targetPath);
            return new UpdateDownloadResult(
                Success: false,
                FilePath: null,
                ExpectedSha256: expectedSha256,
                ActualSha256: null,
                ErrorMessage: $"Installer download failed: {ex.Message}");
        }

        if (!VerifyFileSha256(targetPath, expectedSha256, out var actualSha256, deleteOnMismatch: true))
        {
            return new UpdateDownloadResult(
                Success: false,
                FilePath: null,
                ExpectedSha256: expectedSha256,
                ActualSha256: actualSha256,
                ErrorMessage: "SHA-256 verification failed; downloaded installer was deleted.");
        }

        return new UpdateDownloadResult(
            Success: true,
            FilePath: targetPath,
            ExpectedSha256: expectedSha256,
            ActualSha256: actualSha256,
            ErrorMessage: null);
    }

    private async Task<HttpResponseMessage> SendAllowlistedGetAsync(
        string url,
        string? acceptHeader,
        HttpCompletionOption completionOption,
        CancellationToken cancellationToken)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var currentUri) || !IsAllowedUpdateUri(currentUri))
        {
            throw new InvalidOperationException($"Blocked non-allowlisted update URI: {url}");
        }

        for (var hop = 0; hop <= MaxRedirects; hop++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, currentUri);
            request.Headers.UserAgent.ParseAdd(UserAgent);
            if (!string.IsNullOrWhiteSpace(acceptHeader))
            {
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(acceptHeader));
            }

            var response = await _httpClient.SendAsync(request, completionOption, cancellationToken).ConfigureAwait(false);
            if (IsRedirectStatusCode(response.StatusCode) && response.Headers.Location is { } location)
            {
                var nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
                response.Dispose();

                if (!IsAllowedUpdateUri(nextUri))
                {
                    throw new InvalidOperationException($"Blocked redirect to non-allowlisted URI: {nextUri}");
                }

                currentUri = nextUri;
                continue;
            }

            if (response.RequestMessage?.RequestUri is { } finalUri && !IsAllowedUpdateUri(finalUri))
            {
                response.Dispose();
                throw new InvalidOperationException($"Blocked response from non-allowlisted URI: {finalUri}");
            }

            return response;
        }

        throw new InvalidOperationException("Too many redirects while fetching update resource.");
    }

    private static HttpClient CreateDefaultHttpClient()
    {
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false
        };

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(60)
        };
    }

    private static bool IsRedirectStatusCode(HttpStatusCode statusCode) =>
        statusCode is HttpStatusCode.MovedPermanently
            or HttpStatusCode.Found
            or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect
            or HttpStatusCode.PermanentRedirect;

    private static Version NormalizeVersion(Version version) =>
        new(
            Math.Max(0, version.Major),
            Math.Max(0, version.Minor),
            Math.Max(0, version.Build));

    private static bool HasPreReleaseSuffix(string? versionText)
    {
        if (string.IsNullOrWhiteSpace(versionText))
        {
            return false;
        }

        var cleaned = versionText.Trim().TrimStart('v', 'V');
        var dashIndex = cleaned.IndexOf('-');
        var plusIndex = cleaned.IndexOf('+');
        return dashIndex >= 0 && (plusIndex < 0 || dashIndex < plusIndex);
    }

    private static bool IsValidSha256Hex(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var trimmed = value.Trim();
        if (trimmed.Length != 64)
        {
            return false;
        }

        foreach (var ch in trimmed)
        {
            if (!Uri.IsHexDigit(ch))
            {
                return false;
            }
        }

        return true;
    }

    private static string? TryGetString(JsonElement element, string propertyName) =>
        element.TryGetProperty(propertyName, out var prop) && prop.ValueKind == JsonValueKind.String
            ? prop.GetString()
            : null;

    private static bool TryGetBool(JsonElement element, string propertyName) =>
        element.TryGetProperty(propertyName, out var prop) && prop.ValueKind == JsonValueKind.True;

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
        }
    }
}
