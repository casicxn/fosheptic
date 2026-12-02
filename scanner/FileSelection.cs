using System.IO;

namespace Fosheptic.Scanner;

internal static class FileSelection
{
    internal static int AllowedRead(long budget, long consumed, int bufferSize) =>
        (int)Math.Min(bufferSize, Math.Max(0, budget - consumed));

    internal static bool IsWithinLocalRoot(string path, string root)
    {
        try
        {
            var fullRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            var fullPath = Path.GetFullPath(path);
            return Path.IsPathFullyQualified(fullRoot) && fullRoot.Length >= 3 &&
                char.IsAsciiLetter(fullRoot[0]) && fullRoot[1] == ':' && fullRoot[2] == Path.DirectorySeparatorChar &&
                new DriveInfo(Path.GetPathRoot(fullRoot)!).DriveType is DriveType.Fixed or DriveType.Removable &&
                fullPath.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception error) when (error is ArgumentException or NotSupportedException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    internal static string? RunningInstallRoot(string path)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path)) return null;
            if (path.StartsWith(@"\\", StringComparison.Ordinal)) return null;
            var full = Path.GetFullPath(path);
            if (FileTrust.IsWindowsSystemDirectoryPath(full)) return null;
            var dir = Path.GetDirectoryName(full);
            if (string.IsNullOrWhiteSpace(dir)) return null;
            return IsWithinLocalRoot(full, dir) ? dir : null;
        }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
