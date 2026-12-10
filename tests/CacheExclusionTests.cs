using System.IO;
using Fosheptic.Scanner.Storage;
using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Tests;

public class CacheExclusionTests
{
    [Fact]
    public void CacheExclusionPolicy_detects_game_shader_caches_and_custom_exclusions()
    {
        Assert.True(CacheExclusionPolicy.IsGameOrShaderCacheTarget("nvidia-dxcache", "NVIDIA DXCache", null, @"C:\Users\x\AppData\Local\NVIDIA\DXCache"));
        Assert.True(CacheExclusionPolicy.IsGameOrShaderCacheTarget("gpu-amd-vkcache", "AMD Vulkan Shader Cache", "GPU Shader Cache", @"C:\Users\x\AppData\Local\AMD\VkCache"));
        Assert.True(CacheExclusionPolicy.IsGameOrShaderCacheTarget("custom", "FiveM", null, @"C:\Users\x\AppData\Local\FiveM\cache"));
        Assert.False(CacheExclusionPolicy.IsGameOrShaderCacheTarget("user-temp", "User Temporary Files", "Temp", @"C:\Users\x\AppData\Local\Temp"));

        Assert.True(CacheExclusionPolicy.IsExcluded(
            "nvidia-dxcache", "NVIDIA DXCache", null, @"C:\Users\x\AppData\Local\NVIDIA\DXCache",
            protectGameShaderCaches: true, excludedEntries: []));

        Assert.False(CacheExclusionPolicy.IsExcluded(
            "nvidia-dxcache", "NVIDIA DXCache", null, @"C:\Users\x\AppData\Local\NVIDIA\DXCache",
            protectGameShaderCaches: false, excludedEntries: []));

        Assert.True(CacheExclusionPolicy.IsExcluded(
            "discord-cache", "Discord", "App Cache", @"C:\Users\x\AppData\Roaming\discord\Cache",
            protectGameShaderCaches: true, excludedEntries: ["Discord"]));

        var normalized = CacheExclusionPolicy.NormalizeExclusions(["  Discord ", "discord", "", "C:\\Games\\ModCache"]);
        Assert.Equal(["Discord", "C:\\Games\\ModCache"], normalized);
    }

    [Fact]
    public void PerformanceOptimizer_CleanCaches_preserves_protected_shader_and_excluded_subfolders()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "FoshepticCachePolicy-" + Guid.NewGuid().ToString("N"));
        var userTemp = Path.Combine(tempRoot, "UserTemp");
        var protectedGameTempSubdir = Path.Combine(userTemp, "FiveM");
        var customExcludedSubdir = Path.Combine(userTemp, "Discord");
        var shaderCacheDir = Path.Combine(tempRoot, "DXCache");

        Directory.CreateDirectory(protectedGameTempSubdir);
        Directory.CreateDirectory(customExcludedSubdir);
        Directory.CreateDirectory(shaderCacheDir);

        var safeTempFile = Path.Combine(userTemp, "stale.tmp");
        var gameTempFile = Path.Combine(protectedGameTempSubdir, "game.bin");
        var customExcludedFile = Path.Combine(customExcludedSubdir, "voice.cache");
        var shaderFile = Path.Combine(shaderCacheDir, "shader0.bin");

        File.WriteAllText(safeTempFile, "delete-me");
        File.WriteAllText(gameTempFile, "keep-game");
        File.WriteAllText(customExcludedFile, "keep-discord");
        File.WriteAllText(shaderFile, "keep-shader");

        try
        {
            var perf = new PerformanceOptimizer(
                backupPath: Path.Combine(tempRoot, "backup.json"),
                cacheTargetsOverride:
                [
                    ("user-temp", "User Temp", userTemp),
                    ("nvidia-dxcache", "NVIDIA DXCache", shaderCacheDir)
                ]);

            var res = perf.CleanCaches(
                categoryIds: null,
                protectGameShaderCaches: true,
                excludedEntries: ["Discord"]);

            Assert.False(File.Exists(safeTempFile));
            Assert.True(File.Exists(gameTempFile));
            Assert.True(File.Exists(customExcludedFile));
            Assert.True(File.Exists(shaderFile));
            Assert.DoesNotContain("nvidia-dxcache", res.CleanedTargetIdsForTest());
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void DeepCleaner_and_AppCacheCleaner_skip_protected_and_excluded_targets()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "FoshepticDeepAppExcl-" + Guid.NewGuid().ToString("N"));
        var shaderDir = Path.Combine(tempRoot, "NVIDIA", "DXCache");
        var werDir = Path.Combine(tempRoot, "Microsoft", "Windows", "WER", "ReportArchive");
        var discordCacheDir = Path.Combine(tempRoot, "discord", "Cache");
        var npmCacheDir = Path.Combine(tempRoot, "npm-cache");

        Directory.CreateDirectory(shaderDir);
        Directory.CreateDirectory(werDir);
        Directory.CreateDirectory(discordCacheDir);
        Directory.CreateDirectory(npmCacheDir);

        var shaderFile = Path.Combine(shaderDir, "s.bin");
        var werFile = Path.Combine(werDir, "report.wer");
        var discordFile = Path.Combine(discordCacheDir, "data_0");
        var npmFile = Path.Combine(npmCacheDir, "pkg.tgz");

        File.WriteAllText(shaderFile, "shader");
        File.WriteAllText(werFile, "wer");
        File.WriteAllText(discordFile, "discord");
        File.WriteAllText(npmFile, "npm");

        try
        {
            var deep = new DeepSystemCleanerAndRepair(targetsOverride:
            [
                new("gpu-nvidia-dxcache", "NVIDIA DirectX Shader Cache", "GPU Shader Cache", shaderDir, false),
                new("wer-local-archive", "Windows Error Reporting (User Archive)", "Crash & Error Reports", werDir, false)
            ]);

            var deepRes = deep.CleanTargets(
                ["gpu-nvidia-dxcache", "wer-local-archive"],
                protectGameShaderCaches: true,
                excludedEntries: []);

            Assert.True(File.Exists(shaderFile));
            Assert.False(File.Exists(werFile));
            Assert.DoesNotContain("gpu-nvidia-dxcache", deepRes.CleanedTargetIds);

            var appCleaner = new AppCacheCleaner(targetsOverride:
            [
                new("discord-cache", "Discord", "App Cache", discordCacheDir),
                new("npm-cache-local", "npm", "Developer Cache", npmCacheDir)
            ]);

            var appRes = appCleaner.CleanTargets(
                ["discord-cache", "npm-cache-local"],
                protectGameShaderCaches: true,
                excludedEntries: ["Discord"]);

            Assert.True(File.Exists(discordFile));
            Assert.False(File.Exists(npmFile));
            Assert.DoesNotContain("discord-cache", appRes.CleanedTargetIds);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void AppSettings_persists_game_cache_protection_and_excluded_entries()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "FoshepticSettingsCache-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var settings = new AppSettings(Path.Combine(tempRoot, "settings.json"));
            var initial = settings.Load();
            Assert.True(initial.ProtectGameShaderCaches);
            Assert.Empty(initial.ExcludedCacheEntries);

            settings.Update(s => s with
            {
                ProtectGameShaderCaches = false,
                ExcludedCacheEntries = ["  Steam ", "steam", "Discord"]
            });

            var reloaded = settings.Load();
            Assert.False(reloaded.ProtectGameShaderCaches);
            Assert.Equal(["Steam", "Discord"], reloaded.ExcludedCacheEntries);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }
}

file static class CacheCleanResultTestExtensions
{
    public static IReadOnlyList<string> CleanedTargetIdsForTest(this CacheCleanResult res) => res.CleanedCategories;
}
