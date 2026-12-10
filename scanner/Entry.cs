using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using Fosheptic.Scanner.Analysis;
using Fosheptic.Scanner.Storage;

namespace Fosheptic.Scanner;

internal static class Entry
{
    private const uint AttachParentProcess = unchecked((uint)-1);
    private static int _handlingFatal;
    internal static bool StartInTray { get; private set; }
    internal static SystemTools.SingleInstanceGuard? ActiveSingleInstance { get; private set; }

    internal static string CrashLogPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "FOSHEPTIC",
        "crash.log");

    [STAThread]
    private static int Main(string[] args)
    {
        TaskScheduler.UnobservedTaskException += (_, eventArgs) => eventArgs.SetObserved();

        if (args is { Length: > 0 })
        {
            if (SystemTools.WindowsAutoStartService.HasTrayArgument(args))
            {
                StartInTray = true;
            }
            else
            {
                TryAttachParentConsole();
                return RunCliAsync(args, Console.Out, Console.Error).GetAwaiter().GetResult();
            }
        }

        var guard = new SystemTools.SingleInstanceGuard();
        if (!guard.IsPrimaryInstance)
        {
            _ = guard.TrySignalPrimaryInstance();
            guard.Dispose();
            return 0;
        }

        ActiveSingleInstance = guard;
        App? app = null;

        AppDomain.CurrentDomain.UnhandledException += (_, eventArgs) =>
        {
            var ex = eventArgs.ExceptionObject as Exception;
            WriteCrashLog("AppDomain.UnhandledException", ex);

            if (app is null || Interlocked.Exchange(ref _handlingFatal, 1) != 0)
                return;

            try
            {
                if (app.Dispatcher.HasShutdownStarted || app.Dispatcher.HasShutdownFinished)
                    return;

                app.Dispatcher.Invoke(() =>
                {
                    HandleFatalOnUiThread(app, ex);
                });
            }
            catch
            {
                // Best-effort fatal notification on UI thread.
            }
        };

        try
        {
            app = new App();
            app.DispatcherUnhandledException += (_, eventArgs) =>
            {
                WriteCrashLog("DispatcherUnhandledException", eventArgs.Exception);

                if (Interlocked.Exchange(ref _handlingFatal, 1) != 0)
                {
                    eventArgs.Handled = true;
                    app.Shutdown(3);
                    return;
                }

                eventArgs.Handled = true;
                HandleFatalOnUiThread(app, eventArgs.Exception);
            };

            app.InitializeComponent();
            return app.Run();
        }
        catch (Exception ex)
        {
            WriteCrashLog("Startup.Exception", ex);
            ShowFatalMessageBox(ex);
            return 3;
        }
        finally
        {
            ActiveSingleInstance?.Dispose();
            ActiveSingleInstance = null;
        }
    }

    internal static async Task<int> RunCliAsync(
        string[] args,
        TextWriter stdout,
        TextWriter stderr,
        Func<LocalScanStore?, CancellationToken, Task<StoredScanRecord>>? scanExecutor = null,
        LocalScanStore? store = null,
        BaselineManager? baselineManager = null,
        CancellationToken token = default)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);

        var showHelp = false;
        var runScan = false;
        var diffBaseline = false;
        var redact = false;
        string? exportJsonPath = null;

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            switch (arg.ToLowerInvariant())
            {
                case "--help":
                case "-h":
                case "/?":
                    showHelp = true;
                    break;
                case "--scan":
                    runScan = true;
                    break;
                case "--diff-baseline":
                    diffBaseline = true;
                    break;
                case "--redact":
                    redact = true;
                    break;
                case "--export-json":
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        stderr.WriteLine("Error: --export-json requires an output file path.");
                        return 3;
                    }
                    exportJsonPath = args[++i];
                    break;
                default:
                    stderr.WriteLine($"Error: Unknown argument '{arg}'. Run with --help for usage.");
                    return 3;
            }
        }

        if (showHelp)
        {
            PrintCliHelp(stdout);
            return 0;
        }

        if (!runScan && !diffBaseline && exportJsonPath is null)
        {
            stderr.WriteLine("Error: Specify --scan, --diff-baseline, or --help.");
            return 3;
        }

        try
        {
            var targetStore = store ?? new LocalScanStore();
            var baselineMgr = baselineManager ?? new BaselineManager();
            StoredScanRecord? record = null;

            if (runScan)
            {
                stdout.WriteLine("Fosheptic Headless Scan starting...");
                var executor = scanExecutor ?? ((s, ct) => ScanRunner.RunAsync(null, ct, s));
                record = await executor(targetStore, token);
            }
            else
            {
                var latest = targetStore.ListSummaries().FirstOrDefault();
                if (latest is not null)
                    record = targetStore.Load(latest.Id);
            }

            if (record is null)
            {
                stderr.WriteLine("Error: No scan record available.");
                return 3;
            }

            var triage = SmartTriage.Evaluate(record.Report, record.Analysis);
            var hasSuspicious = triage.SuspiciousCount > 0 ||
                                triage.SuspiciousFindings.Count > 0 ||
                                string.Equals(record.Verdict, "review_required", StringComparison.OrdinalIgnoreCase);

            if (runScan)
            {
                stdout.WriteLine($"Scan ID     : {record.Id}");
                stdout.WriteLine($"Verdict     : {triage.VerdictLabel} ({triage.RiskScore}/100)");
                stdout.WriteLine($"Evidence    : {record.EvidenceCount} items | Collectors: {record.AssessedCollectors}/{record.TotalCollectors}");
                stdout.WriteLine($"Breakdown   : OS={triage.WindowsOsCount}, Trusted={triage.TrustedThirdPartyCount}, Unsigned={triage.UnsignedSoftwareCount}, Utilities={triage.SystemUtilityCount}, Suspicious={triage.SuspiciousCount}");
                stdout.WriteLine($"Summary     : {(redact ? PiiRedactor.Redact(triage.VerdictSummary) : triage.VerdictSummary)}");
            }

            if (exportJsonPath is not null)
            {
                if (redact)
                    ReportExporter.ExportRedactedJson(record, exportJsonPath);
                else
                    ReportExporter.ExportJsonToFile(record, exportJsonPath);

                stdout.WriteLine($"Exported {(redact ? "PII-redacted " : "")}JSON: {exportJsonPath}");
            }

            if (diffBaseline)
            {
                var baseline = baselineMgr.LoadBaseline();
                if (baseline is null)
                {
                    if (!runScan)
                    {
                        stderr.WriteLine($"Error: Golden baseline not found at '{baselineMgr.BaselinePath}'.");
                        return 3;
                    }
                    stdout.WriteLine($"Baseline    : Not found at {baselineMgr.BaselinePath} (diff skipped).");
                }
                else
                {
                    var diff = BaselineManager.CompareWithBaseline(baseline, record.Report);
                    stdout.WriteLine(
                        $"BaselineDiff: Added={diff.AddedItems.Count}, Removed={diff.RemovedItems.Count}, Changed={diff.ChangedItems.Count}, NewSuspicious={diff.NewSuspiciousCount}, NewStartupOrDriver={diff.NewStartupOrDriverCount}");
                    if (diff.NewSuspiciousCount > 0)
                        hasSuspicious = true;
                }
            }

            return hasSuspicious ? 2 : 0;
        }
        catch (OperationCanceledException)
        {
            stderr.WriteLine("Error: Scan cancelled.");
            return 3;
        }
        catch (Exception ex)
        {
            WriteCrashLog("CLI.Exception", ex);
            stderr.WriteLine($"Error: {ex.Message}");
            return 3;
        }
    }

    private static void PrintCliHelp(TextWriter stdout)
    {
        stdout.WriteLine("Fosheptic — Windows System Scanner & Diagnostics Suite");
        stdout.WriteLine();
        stdout.WriteLine("Usage:");
        stdout.WriteLine("  FOSHEPTIC.exe                       Launch WPF Studio GUI");
        stdout.WriteLine("  FOSHEPTIC.exe --tray                Launch minimized directly into Windows System Tray");
        stdout.WriteLine("  FOSHEPTIC.exe [options]             Run in headless CLI mode");
        stdout.WriteLine();
        stdout.WriteLine("Options:");
        stdout.WriteLine("  --help                              Show this help message and exit (0)");
        stdout.WriteLine("  --scan                              Run full local system scan without opening GUI");
        stdout.WriteLine("  --export-json <path>                Write scan report JSON to <path>");
        stdout.WriteLine("  --redact                            Mask username, hostname, user paths, private IP/MAC");
        stdout.WriteLine("  --diff-baseline                     Compare scan against saved golden baseline");
        stdout.WriteLine();
        stdout.WriteLine("Exit Codes:");
        stdout.WriteLine("  0 = Clean / Success");
        stdout.WriteLine("  2 = Suspicious findings detected");
        stdout.WriteLine("  3 = Error or invalid arguments");
    }

    private static void TryAttachParentConsole()
    {
        if (!OperatingSystem.IsWindows())
            return;

        try
        {
            if (!Console.IsOutputRedirected || !Console.IsErrorRedirected)
                _ = AttachConsole(AttachParentProcess);
        }
        catch
        {
            // Ignore when parent has no console window.
        }
    }

    private static void HandleFatalOnUiThread(App app, Exception? ex)
    {
        try
        {
            if (app.MainWindow is ScanWindow window && window.IsVisible)
            {
                Interlocked.Exchange(ref _handlingFatal, 0);
                window.ReportFatalFailure("Beklenmeyen bir hata oluştu. Lütfen yeniden deneyin.");
                return;
            }
        }
        catch (Exception reportEx)
        {
            WriteCrashLog("ReportFatalFailure.Exception", reportEx);
        }

        ShowFatalMessageBox(ex);
        try
        {
            app.Shutdown(3);
        }
        catch
        {
            Environment.Exit(3);
        }
    }

    private static void ShowFatalMessageBox(Exception? ex)
    {
        try
        {
            var detail = ex is null ? "Unknown startup failure." : $"{ex.GetType().Name}: {ex.Message}";
            MessageBox.Show(
                $"FOSHEPTIC başlatılamadı / failed to start.\n\n{detail}\n\nLog: {CrashLogPath}",
                "FOSHEPTIC — Startup Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
        catch
        {
            // Ignore if UI subsystem cannot display dialogs.
        }
    }

    internal static void WriteCrashLog(string source, Exception? ex)
    {
        try
        {
            var path = CrashLogPath;
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);
            var entry = $"[{DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture)}] [{source}]\n{ex}\n\n";
            File.AppendAllText(path, entry);
        }
        catch
        {
            // Never throw from crash logger.
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AttachConsole(uint dwProcessId);
}
