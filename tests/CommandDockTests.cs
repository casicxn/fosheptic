using System.IO;
using System.Windows;
using Fosheptic.Scanner.Storage;
using Fosheptic.Scanner.SystemTools;
using Xunit;

namespace Fosheptic.Tests;

public sealed class CommandDockTests
{
    [Fact]
    public void ResolveOppositeDockEdge_maps_all_taskbar_edges()
    {
        Assert.Equal(DockEdge.Top, TaskbarEdgeDetector.ResolveOppositeDockEdge(DockEdge.Bottom));
        Assert.Equal(DockEdge.Bottom, TaskbarEdgeDetector.ResolveOppositeDockEdge(DockEdge.Top));
        Assert.Equal(DockEdge.Right, TaskbarEdgeDetector.ResolveOppositeDockEdge(DockEdge.Left));
        Assert.Equal(DockEdge.Left, TaskbarEdgeDetector.ResolveOppositeDockEdge(DockEdge.Right));
    }

    [Fact]
    public void DetectTaskbarEdgeFromRects_detects_all_four_edges()
    {
        Assert.Equal(DockEdge.Bottom, TaskbarEdgeDetector.DetectTaskbarEdgeFromRects(new Rect(0, 0, 1920, 1032), 1920, 1080));
        Assert.Equal(DockEdge.Top, TaskbarEdgeDetector.DetectTaskbarEdgeFromRects(new Rect(0, 48, 1920, 1032), 1920, 1080));
        Assert.Equal(DockEdge.Left, TaskbarEdgeDetector.DetectTaskbarEdgeFromRects(new Rect(64, 0, 1856, 1080), 1920, 1080));
        Assert.Equal(DockEdge.Right, TaskbarEdgeDetector.DetectTaskbarEdgeFromRects(new Rect(0, 0, 1856, 1080), 1920, 1080));
    }

    [Fact]
    public void ComputeDockPosition_centers_on_opposite_edge()
    {
        var work = new Rect(0, 0, 1920, 1032);

        var topPos = TaskbarEdgeDetector.ComputeDockPosition(DockEdge.Top, work, 500, 48, margin: 4);
        Assert.Equal(710, topPos.X);
        Assert.Equal(4, topPos.Y);

        var bottomPos = TaskbarEdgeDetector.ComputeDockPosition(DockEdge.Bottom, work, 500, 48, margin: 4);
        Assert.Equal(710, bottomPos.X);
        Assert.Equal(980, bottomPos.Y);

        var leftPos = TaskbarEdgeDetector.ComputeDockPosition(DockEdge.Left, work, 120, 300, margin: 4);
        Assert.Equal(4, leftPos.X);
        Assert.Equal(366, leftPos.Y);

        var rightPos = TaskbarEdgeDetector.ComputeDockPosition(DockEdge.Right, work, 120, 300, margin: 4);
        Assert.Equal(1796, rightPos.X);
        Assert.Equal(366, rightPos.Y);
    }

    [Fact]
    public void AppSettings_EnableCommandDock_defaults_true_and_roundtrips()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"fosheptic-dock-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var settings = new AppSettings(Path.Combine(tempDir, "settings.json"));
            var initial = settings.Load();
            Assert.True(initial.EnableCommandDock);

            settings.Save(initial with { EnableCommandDock = false });
            var reloaded = settings.Load();
            Assert.False(reloaded.EnableCommandDock);
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }
}
