using System.IO;

namespace Fosheptic.Scanner.SystemTools;

internal static class CacheExclusionPolicy
{
    private static readonly HashSet<string> GameShaderTargetIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "dx-shader-cache",
        "nvidia-dxcache",
        "amd-dxcache",
        "intel-shadercache",
        "gpu-nvidia-dxcache",
        "gpu-nvidia-glcache",
        "gpu-nvidia-nvcache-local",
        "gpu-amd-dxcache",
        "gpu-amd-dxccache",
        "gpu-amd-glcache",
        "gpu-amd-vkcache",
        "gpu-intel-shadercache",
        "gpu-directx-d3dscache"
    };

    private static readonly string[] GameShaderPathMarkers =
    [
        @"\D3DSCache",
        @"\NVIDIA\DXCache",
        @"\NVIDIA\GLCache",
        @"\NVIDIA Corporation\NV_Cache",
        @"\AMD\DxCache",
        @"\AMD\DxcCache",
        @"\AMD\GLCache",
        @"\AMD\VkCache",
        @"\Intel\ShaderCache",
        "shadercache",
        "dxcache",
        "glcache",
        "vkcache",
        "nv_cache",
        "fivem",
        "steam",
        "epicgames",
        "riot games",
        "rockstar games",
        "ubisoft",
        "battle.net",
        "xboxgames"
    ];

    internal static IReadOnlyList<string> NormalizeExclusions(IEnumerable<string>? entries)
    {
        if (entries is null)
            return [];

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<string>();
        foreach (var raw in entries)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;

            var trimmed = raw.Trim();
            if (seen.Add(trimmed))
                result.Add(trimmed);
        }
        return result;
    }

    internal static bool IsGameOrShaderCacheTarget(
        string? id,
        string? label,
        string? category,
        string? path)
    {
        if (!string.IsNullOrWhiteSpace(id) && GameShaderTargetIds.Contains(id.Trim()))
            return true;

        if (!string.IsNullOrWhiteSpace(category) &&
            category.Contains("Shader", StringComparison.OrdinalIgnoreCase))
            return true;

        if (!string.IsNullOrWhiteSpace(label) &&
            (label.Contains("Shader", StringComparison.OrdinalIgnoreCase) ||
             label.Contains("DXCache", StringComparison.OrdinalIgnoreCase) ||
             label.Contains("DxCache", StringComparison.OrdinalIgnoreCase) ||
             label.Contains("D3DSCache", StringComparison.OrdinalIgnoreCase) ||
             label.Contains("NV_Cache", StringComparison.OrdinalIgnoreCase) ||
             label.Contains("GLCache", StringComparison.OrdinalIgnoreCase) ||
             label.Contains("VkCache", StringComparison.OrdinalIgnoreCase)))
            return true;

        if (!string.IsNullOrWhiteSpace(path))
        {
            var norm = path.Trim().Replace('/', '\\');
            foreach (var marker in GameShaderPathMarkers)
            {
                if (norm.Contains(marker, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }

        return false;
    }

    internal static bool IsExcluded(
        string? id,
        string? label,
        string? category,
        string? path,
        bool protectGameShaderCaches,
        IReadOnlyList<string>? excludedEntries)
    {
        if (protectGameShaderCaches && IsGameOrShaderCacheTarget(id, label, category, path))
            return true;

        if (excludedEntries is null || excludedEntries.Count == 0)
            return false;

        var normTargetPath = NormalizePathSafe(path);
        foreach (var entry in excludedEntries)
        {
            if (string.IsNullOrWhiteSpace(entry))
                continue;

            var term = entry.Trim();
            if (!string.IsNullOrWhiteSpace(id) && id.Contains(term, StringComparison.OrdinalIgnoreCase))
                return true;
            if (!string.IsNullOrWhiteSpace(label) && label.Contains(term, StringComparison.OrdinalIgnoreCase))
                return true;
            if (!string.IsNullOrWhiteSpace(category) && category.Contains(term, StringComparison.OrdinalIgnoreCase))
                return true;
            if (!string.IsNullOrWhiteSpace(path) && path.Contains(term, StringComparison.OrdinalIgnoreCase))
                return true;

            var normEntryPath = NormalizePathSafe(term);
            if (!string.IsNullOrWhiteSpace(normTargetPath) &&
                !string.IsNullOrWhiteSpace(normEntryPath) &&
                (normTargetPath.Equals(normEntryPath, StringComparison.OrdinalIgnoreCase) ||
                 normTargetPath.StartsWith(normEntryPath + "\\", StringComparison.OrdinalIgnoreCase) ||
                 normEntryPath.StartsWith(normTargetPath + "\\", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool ShouldSkipPath(
        string? fullPath,
        bool protectGameShaderCaches,
        IReadOnlyList<string>? excludedEntries)
    {
        if (string.IsNullOrWhiteSpace(fullPath))
            return true;

        var norm = NormalizePathSafe(fullPath);
        if (protectGameShaderCaches)
        {
            foreach (var marker in GameShaderPathMarkers)
            {
                if (norm.Contains(marker, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }

        if (excludedEntries is null || excludedEntries.Count == 0)
            return false;

        foreach (var entry in excludedEntries)
        {
            if (string.IsNullOrWhiteSpace(entry))
                continue;

            var term = entry.Trim();
            if (norm.Contains(term, StringComparison.OrdinalIgnoreCase))
                return true;

            var normEntry = NormalizePathSafe(term);
            if (!string.IsNullOrWhiteSpace(normEntry) &&
                (norm.Equals(normEntry, StringComparison.OrdinalIgnoreCase) ||
                 norm.StartsWith(normEntry + "\\", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    private static string NormalizePathSafe(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return string.Empty;

        var raw = path.Trim().Replace('/', '\\').TrimEnd('\\');
        if (raw.IndexOf('\\') < 0 && raw.IndexOf(':') < 0)
            return raw;

        try
        {
            return Path.GetFullPath(raw).Replace('/', '\\').TrimEnd('\\');
        }
        catch
        {
            return raw;
        }
    }
}
