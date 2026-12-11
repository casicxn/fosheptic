using System.Runtime.InteropServices;
using System.Windows;

namespace Fosheptic.Scanner.SystemTools;

internal enum DockEdge
{
    Top,
    Bottom,
    Left,
    Right
}

internal static class TaskbarEdgeDetector
{
    private const uint AbmGetTaskbarPos = 0x00000005;
    private const int QunsBusy = 2;
    private const int QunsRunningD3DFullScreen = 3;
    private const int QunsPresentationMode = 4;

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct APPBARDATA
    {
        public int cbSize;
        public nint hWnd;
        public uint uCallbackMessage;
        public uint uEdge;
        public RECT rc;
        public nint lParam;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("shell32.dll")]
    private static extern nuint SHAppBarMessage(uint dwMessage, ref APPBARDATA pData);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("shell32.dll")]
    private static extern int SHQueryUserNotificationState(out int pquns);

    internal static DockEdge ResolveOppositeDockEdge(DockEdge taskbarEdge) => taskbarEdge switch
    {
        DockEdge.Bottom => DockEdge.Top,
        DockEdge.Top => DockEdge.Bottom,
        DockEdge.Left => DockEdge.Right,
        DockEdge.Right => DockEdge.Left,
        _ => DockEdge.Top
    };

    internal static DockEdge DetectTaskbarEdgeFromRects(Rect workArea, double screenWidth, double screenHeight)
    {
        if (workArea.Top > 1.0)
            return DockEdge.Top;
        if (screenHeight - workArea.Bottom > 1.0)
            return DockEdge.Bottom;
        if (workArea.Left > 1.0)
            return DockEdge.Left;
        if (screenWidth - workArea.Right > 1.0)
            return DockEdge.Right;
        return DockEdge.Bottom;
    }

    internal static DockEdge DetectTaskbarEdge()
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                var data = new APPBARDATA
                {
                    cbSize = Marshal.SizeOf<APPBARDATA>()
                };
                if (SHAppBarMessage(AbmGetTaskbarPos, ref data) != 0)
                {
                    return data.uEdge switch
                    {
                        0 => DockEdge.Left,
                        1 => DockEdge.Top,
                        2 => DockEdge.Right,
                        3 => DockEdge.Bottom,
                        _ => DockEdge.Bottom
                    };
                }
            }
            catch
            {
                // Fall back to work-area geometry
            }
        }

        return DetectTaskbarEdgeFromRects(
            SystemParameters.WorkArea,
            SystemParameters.PrimaryScreenWidth,
            SystemParameters.PrimaryScreenHeight);
    }

    internal static Point ComputeDockPosition(
        DockEdge dockEdge,
        Rect workArea,
        double dockWidth,
        double dockHeight,
        double margin = 10.0)
    {
        var w = Math.Max(1.0, dockWidth);
        var h = Math.Max(1.0, dockHeight);

        return dockEdge switch
        {
            DockEdge.Top => new Point(
                Math.Round(workArea.Left + Math.Max(0, (workArea.Width - w) / 2.0)),
                Math.Round(workArea.Top + margin)),
            DockEdge.Bottom => new Point(
                Math.Round(workArea.Left + Math.Max(0, (workArea.Width - w) / 2.0)),
                Math.Round(workArea.Bottom - h - margin)),
            DockEdge.Left => new Point(
                Math.Round(workArea.Left + margin),
                Math.Round(workArea.Top + Math.Max(0, (workArea.Height - h) / 2.0))),
            DockEdge.Right => new Point(
                Math.Round(workArea.Right - w - margin),
                Math.Round(workArea.Top + Math.Max(0, (workArea.Height - h) / 2.0))),
            _ => new Point(
                Math.Round(workArea.Left + Math.Max(0, (workArea.Width - w) / 2.0)),
                Math.Round(workArea.Top + margin))
        };
    }

    internal static bool IsFullscreenAppActive()
    {
        if (!OperatingSystem.IsWindows())
            return false;

        try
        {
            if (SHQueryUserNotificationState(out var state) == 0)
            {
                return state is QunsBusy or QunsRunningD3DFullScreen or QunsPresentationMode;
            }
        }
        catch
        {
            // Keep dock visible if notification state query is unavailable
        }
        return false;
    }
}
