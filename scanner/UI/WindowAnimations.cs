using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace Fosheptic.Scanner.UI;

internal static class WindowAnimations
{
    public const double CompactWidth = 640;
    public const double CompactHeight = 400;
    public const double StudioMinWidth = 960;
    public const double StudioMinHeight = 620;

    private static int _highRefreshConfigured;

    public static void EnableHighRefreshRate()
    {
        if (Interlocked.Exchange(ref _highRefreshConfigured, 1) == 1) return;
        try
        {
            Timeline.DesiredFrameRateProperty.OverrideMetadata(
                typeof(Timeline),
                new FrameworkPropertyMetadata { DefaultValue = 120 });
        }
        catch
        {
            // Ignore if already overridden by host or test runner
        }
    }

    public static void AnimatePanelEntranceAsync(FrameworkElement panel)
    {
        if (!SystemParameters.ClientAreaAnimation)
        {
            panel.Opacity = 1;
            return;
        }

        if (panel.RenderTransform is not TransformGroup group ||
            group.Children.Count < 2 ||
            group.Children[0] is not TranslateTransform translate ||
            group.Children[1] is not ScaleTransform scale)
        {
            translate = new TranslateTransform(0, 14);
            scale = new ScaleTransform(0.985, 0.985);
            group = new TransformGroup();
            group.Children.Add(translate);
            group.Children.Add(scale);
            panel.RenderTransformOrigin = new Point(0.5, 0.2);
            panel.RenderTransform = group;
        }

        var ease = new QuinticEase { EasingMode = EasingMode.EaseOut };
        var dur = TimeSpan.FromMilliseconds(220);

        panel.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0.0, 1.0, dur) { EasingFunction = ease });
        translate.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(14.0, 0.0, dur) { EasingFunction = ease });
        scale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(0.985, 1.0, dur) { EasingFunction = ease });
        scale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(0.985, 1.0, dur) { EasingFunction = ease });
    }

    public static void AnimateProgressBar(ProgressBar bar, double targetValue, int durationMs = 240)
    {
        var clamped = Math.Clamp(targetValue, bar.Minimum, bar.Maximum);
        if (!SystemParameters.ClientAreaAnimation || durationMs <= 0)
        {
            bar.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, null);
            bar.Value = clamped;
            return;
        }

        var anim = new DoubleAnimation(clamped, TimeSpan.FromMilliseconds(durationMs))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        bar.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, anim);
    }

    private const uint SwpNoZOrder = 0x0004;
    private const uint SwpNoActivate = 0x0010;

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowPos(
        nint hWnd,
        nint hWndInsertAfter,
        int x,
        int y,
        int cx,
        int cy,
        uint uFlags);

    public static Rect GetCompactBounds()
    {
        var work = SystemParameters.WorkArea;
        var w = Math.Min(CompactWidth, Math.Max(480, work.Width - 24));
        var h = Math.Min(CompactHeight, Math.Max(340, work.Height - 24));
        var left = work.Left + (work.Width - w) / 2.0;
        var top = work.Top + (work.Height - h) / 2.0;
        return new Rect(left, top, w, h);
    }

    public static Rect GetStudioBounds()
    {
        var work = SystemParameters.WorkArea;
        var w = Math.Min(1280, Math.Max(720, work.Width - 48));
        var h = Math.Min(820, Math.Max(540, work.Height - 48));
        var left = work.Left + (work.Width - w) / 2.0;
        var top = work.Top + (work.Height - h) / 2.0;
        return new Rect(left, top, w, h);
    }

    public static Task AnimateBoundsAsync(Window window, Rect target, int durationMs = 260)
    {
        if (!SystemParameters.ClientAreaAnimation || durationMs <= 0)
        {
            ApplyFinalBounds(window, target);
            return Task.CompletedTask;
        }

        var hwnd = new WindowInteropHelper(window).Handle;
        var source = PresentationSource.FromVisual(window);
        if (hwnd == nint.Zero || source?.CompositionTarget is null)
        {
            ApplyFinalBounds(window, target);
            return Task.CompletedTask;
        }

        var transform = source.CompositionTarget.TransformToDevice;
        var dpiX = transform.M11 > 0 ? transform.M11 : 1.0;
        var dpiY = transform.M22 > 0 ? transform.M22 : 1.0;

        var startLeft = double.IsNaN(window.Left) ? target.Left : window.Left;
        var startTop = double.IsNaN(window.Top) ? target.Top : window.Top;
        var startW = window.ActualWidth > 0 ? window.ActualWidth : window.Width;
        var startH = window.ActualHeight > 0 ? window.ActualHeight : window.Height;

        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sw = Stopwatch.StartNew();
        var totalMs = (double)durationMs;

        void OnRender(object? sender, EventArgs e)
        {
            var rawT = Math.Clamp(sw.Elapsed.TotalMilliseconds / totalMs, 0.0, 1.0);
            // Smooth CubicEaseOut: 1 - (1 - t)^3
            var inv = 1.0 - rawT;
            var eased = 1.0 - (inv * inv * inv);

            var curLeft = startLeft + (target.Left - startLeft) * eased;
            var curTop = startTop + (target.Top - startTop) * eased;
            var curW = startW + (target.Width - startW) * eased;
            var curH = startH + (target.Height - startH) * eased;

            _ = SetWindowPos(
                hwnd,
                nint.Zero,
                (int)Math.Round(curLeft * dpiX),
                (int)Math.Round(curTop * dpiY),
                (int)Math.Round(curW * dpiX),
                (int)Math.Round(curH * dpiY),
                SwpNoZOrder | SwpNoActivate);

            if (rawT >= 1.0)
            {
                CompositionTarget.Rendering -= OnRender;
                ApplyFinalBounds(window, target);
                tcs.TrySetResult(true);
            }
        }

        CompositionTarget.Rendering += OnRender;
        return tcs.Task;
    }

    public static Task FadeAsync(UIElement element, double from, double to, int durationMs)
    {
        if (!SystemParameters.ClientAreaAnimation || durationMs <= 0)
        {
            element.BeginAnimation(UIElement.OpacityProperty, null);
            element.Opacity = to;
            return Task.CompletedTask;
        }

        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var anim = new DoubleAnimation(from, to, TimeSpan.FromMilliseconds(durationMs))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        anim.Completed += (_, _) =>
        {
            element.BeginAnimation(UIElement.OpacityProperty, null);
            element.Opacity = to;
            tcs.TrySetResult(true);
        };
        element.BeginAnimation(UIElement.OpacityProperty, anim);
        return tcs.Task;
    }

    private static void ApplyFinalBounds(Window window, Rect target)
    {
        window.BeginAnimation(FrameworkElement.WidthProperty, null);
        window.BeginAnimation(FrameworkElement.HeightProperty, null);
        window.BeginAnimation(Window.LeftProperty, null);
        window.BeginAnimation(Window.TopProperty, null);
        window.Left = target.Left;
        window.Top = target.Top;
        window.Width = target.Width;
        window.Height = target.Height;
    }
}
