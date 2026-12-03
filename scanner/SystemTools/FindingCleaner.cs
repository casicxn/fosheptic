using System.IO;
using System.Runtime.InteropServices;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record FindingCleanResult(bool Success, string Message, string NormalizedPath);

internal static class FindingCleaner
{
    private const uint FoDelete = 0x0003;
    private const ushort FofSilent = 0x0004;
    private const ushort FofNoConfirmation = 0x0010;
    private const ushort FofAllowUndo = 0x0040;
    private const ushort FofNoErrorUi = 0x0400;

    internal static bool CanSafelyClean(string? path) => CanSafelyClean(path, out _);

    internal static bool CanSafelyClean(string? path, out string reason)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            reason = "No target file path was provided.";
            return false;
        }

        var trimmed = path.Trim().Trim('"');
        if (trimmed.Any(char.IsControl))
        {
            reason = "Target path contains invalid control characters.";
            return false;
        }

        if (!Path.IsPathRooted(trimmed))
        {
            reason = "Only full rooted file paths can be cleaned.";
            return false;
        }

        string normalized;
        try
        {
            normalized = Path.GetFullPath(trimmed).Replace('/', '\\').TrimEnd('\\');
        }
        catch (Exception ex)
        {
            reason = $"Invalid file path: {ex.Message}";
            return false;
        }

        if (normalized.Length <= 3 || normalized.EndsWith(':'))
        {
            reason = "Drive roots cannot be deleted.";
            return false;
        }

        if (FileTrust.IsWindowsSystemDirectoryPath(normalized))
        {
            reason = "Protected Windows OS directory files cannot be deleted.";
            return false;
        }

        if (IsUnderProtectedWindowsPath(normalized))
        {
            reason = "Protected Windows system paths cannot be deleted.";
            return false;
        }

        var appBase = Path.GetFullPath(AppContext.BaseDirectory).Replace('/', '\\').TrimEnd('\\');
        if (!string.IsNullOrEmpty(appBase) &&
            (normalized.Equals(appBase, StringComparison.OrdinalIgnoreCase) ||
             normalized.StartsWith(appBase + "\\", StringComparison.OrdinalIgnoreCase)))
        {
            reason = "Fosheptic application files cannot be deleted.";
            return false;
        }

        if (!File.Exists(normalized) && !Directory.Exists(normalized))
        {
            reason = "Target path does not exist on disk.";
            return false;
        }

        if (HasReparsePointInChain(normalized))
        {
            reason = "Symbolic links and NTFS junctions are blocked for safety.";
            return false;
        }

        reason = "Safe to move to Windows Recycle Bin.";
        return true;
    }

    internal static FindingCleanResult MoveFindingToRecycleBin(string? path)
    {
        var raw = path?.Trim() ?? string.Empty;
        if (!CanSafelyClean(raw, out var reason))
            return new(false, reason, TryNormalize(raw));

        var normalized = Path.GetFullPath(raw.Trim('"')).Replace('/', '\\').TrimEnd('\\');

        if (!OperatingSystem.IsWindows())
            return new(false, "Recycle Bin deletion via SHFileOperationW is supported on Windows only.", normalized);

        var (code, aborted) = MoveToRecycleBinNative(normalized);
        if (code == 0 && !aborted)
            return new(true, $"Moved '{Path.GetFileName(normalized)}' to Windows Recycle Bin.", normalized);

        return new(false, $"Could not move '{Path.GetFileName(normalized)}' to Recycle Bin (code 0x{code:X}).", normalized);
    }

    internal static bool IsUnderProtectedWindowsPath(string normalizedPath)
    {
        var norm = normalizedPath.Replace('/', '\\').TrimEnd('\\');

        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(winDir)) winDir = @"C:\Windows";
        winDir = Path.GetFullPath(winDir).Replace('/', '\\').TrimEnd('\\');

        if (norm.Equals(winDir, StringComparison.OrdinalIgnoreCase) ||
            norm.StartsWith(winDir + "\\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (norm.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase) &&
            (norm.Length == 10 || norm[10] == '\\'))
        {
            return true;
        }

        string[] programRoots =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            @"C:\Program Files",
            @"C:\Program Files (x86)"
        ];

        foreach (var root in programRoots)
        {
            if (string.IsNullOrWhiteSpace(root)) continue;
            var cleanRoot = root.Replace('/', '\\').TrimEnd('\\');
            if (norm.Equals(cleanRoot, StringComparison.OrdinalIgnoreCase))
                return true;

            if (norm.StartsWith(cleanRoot + "\\Windows", StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static bool HasReparsePointInChain(string normalizedPath)
    {
        try
        {
            if ((File.GetAttributes(normalizedPath) & FileAttributes.ReparsePoint) != 0)
                return true;

            var current = Path.GetDirectoryName(normalizedPath);
            while (!string.IsNullOrEmpty(current) && current.Length > 3)
            {
                if (Directory.Exists(current) &&
                    (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }
                current = Path.GetDirectoryName(current);
            }
            return false;
        }
        catch
        {
            return true;
        }
    }

    private static string TryNormalize(string raw)
    {
        try
        {
            return string.IsNullOrWhiteSpace(raw) ? string.Empty : Path.GetFullPath(raw.Trim('"'));
        }
        catch
        {
            return raw;
        }
    }

    private static (int ResultCode, bool Aborted) MoveToRecycleBinNative(string fullPath)
    {
        var fromPtr = Marshal.StringToHGlobalUni(fullPath + "\0");
        try
        {
            var op = new ShFileOpStructW
            {
                hwnd = IntPtr.Zero,
                wFunc = FoDelete,
                pFrom = fromPtr,
                pTo = IntPtr.Zero,
                fFlags = FofAllowUndo | FofNoConfirmation | FofSilent | FofNoErrorUi,
                fAnyOperationsAborted = false,
                hNameMappings = IntPtr.Zero,
                lpszProgressTitle = IntPtr.Zero
            };
            var code = SHFileOperationW(ref op);
            return (code, op.fAnyOperationsAborted);
        }
        finally
        {
            Marshal.FreeHGlobal(fromPtr);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ShFileOpStructW
    {
        internal IntPtr hwnd;
        internal uint wFunc;
        internal IntPtr pFrom;
        internal IntPtr pTo;
        internal ushort fFlags;
        [MarshalAs(UnmanagedType.Bool)]
        internal bool fAnyOperationsAborted;
        internal IntPtr hNameMappings;
        internal IntPtr lpszProgressTitle;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int SHFileOperationW(ref ShFileOpStructW lpFileOp);
}
