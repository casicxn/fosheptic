using System.IO;

namespace Fosheptic.Scanner;

internal static class StartupProjection06
{
    internal sealed record Target(string Name, string? LocalPath, string? LocationClass);

    internal static Target? Resolve(string? command, bool isPath = false)
    {
        if (command is null || command.Length is 0 or > 2048 || command.Any(c => char.IsControl(c))) return null;
        command = command.Trim();
        string path;
        if (isPath) path = command.Trim('"');
        else if (command.StartsWith('"'))
        {
            var end = command.IndexOf('"', 1);
            if (end <= 1 || end + 1 < command.Length && !char.IsWhiteSpace(command[end + 1])) return null;
            path = command[1..end];
        }
        else
        {
            var end = command.IndexOfAny([' ', '\t']);
            path = end < 0 ? command : command[..end];
        }
        path = Environment.ExpandEnvironmentVariables(path);
        if (path.Contains('%') || path.Contains('"')) return null;
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (path.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) path = Path.Combine(windows, path[12..]);
        if (path.StartsWith(@"\??\", StringComparison.Ordinal)) path = path[4..];
        if (path.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase)) path = Path.Combine(windows, path);
        var name = WindowsEventProjection.Basename(path);
        if (name is null || Path.GetExtension(name).ToLowerInvariant() is not (".exe" or ".dll" or ".sys" or ".com")) return null;
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) || path.Contains('/')) return new(name, null, null);
        try
        {
            path = Path.GetFullPath(path);
            var root = Path.GetPathRoot(path);
            if (root is null || root.Length != 3 || root[1] != ':' || new DriveInfo(root).DriveType != DriveType.Fixed) return new(name, null, null);
            if (!File.Exists(path) || Reparse(path)) return new(name, null, null);
            return new(name, path, Location(path));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or System.Security.SecurityException) { return new(name, null, null); }
    }

    internal static string Location(string path)
    {
        bool Inside(string root) => !string.IsNullOrEmpty(root) && path.StartsWith(root.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
        if (Inside(Path.GetTempPath())) return "temporary";
        if (Inside(Environment.GetFolderPath(Environment.SpecialFolder.Windows))) return "system";
        if (Inside(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)) || Inside(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86))) return "program-files";
        if (Inside(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))) return "user-profile";
        return "other-local";
    }

    private static bool Reparse(string path)
    {
        for (var current = path; current is not null; current = Path.GetDirectoryName(current))
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) return true;
        return false;
    }
}
