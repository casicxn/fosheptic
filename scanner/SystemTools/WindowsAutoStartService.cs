using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record AutoStartOperationResult(bool Success, bool IsEnabled, string Message);

internal static class WindowsAutoStartService
{
    internal const string TaskName = "FoshepticAutoStart";
    private const string LegacyRunSubKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string LegacyValueName = "Fosheptic";

    private static readonly HashSet<string> CliFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--scan",
        "--diff-baseline",
        "--help",
        "-h",
        "/?",
        "--export-json",
        "--redact"
    };

    public static string BuildStartupCommand(string exePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(exePath);
        return $"\"{exePath.Trim().Trim('"')}\" --tray";
    }

    public static bool HasTrayArgument(string[]? args)
    {
        if (args is null || args.Length == 0)
            return false;

        var hasTray = false;
        foreach (var raw in args)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var trimmed = raw.Trim();
            if (CliFlags.Contains(trimmed))
                return false;
            if (string.Equals(trimmed, "--tray", StringComparison.OrdinalIgnoreCase))
                hasTray = true;
        }
        return hasTray;
    }

    public static string BuildTaskXml(string exePath, string? userId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(exePath);

        var cleanExe = exePath.Trim().Trim('"');
        if (cleanExe.Any(char.IsControl))
            throw new ArgumentException("Executable path contains invalid control characters.", nameof(exePath));

        var workingDir = Path.GetDirectoryName(cleanExe);
        if (string.IsNullOrWhiteSpace(workingDir))
            workingDir = Environment.CurrentDirectory;

        var resolvedUser = string.IsNullOrWhiteSpace(userId) ? ResolveCurrentUserId() : userId.Trim();
        var escapedUser = SecurityElement.Escape(resolvedUser) ?? string.Empty;
        var escapedCommand = SecurityElement.Escape(cleanExe) ?? string.Empty;
        var escapedWorkingDir = SecurityElement.Escape(workingDir) ?? string.Empty;

        var triggerUserLine = string.IsNullOrWhiteSpace(escapedUser)
            ? string.Empty
            : $"\r\n      <UserId>{escapedUser}</UserId>";
        var principalUserLine = string.IsNullOrWhiteSpace(escapedUser)
            ? string.Empty
            : $"\r\n      <UserId>{escapedUser}</UserId>";

        return
$"""
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Starts Fosheptic minimized to the Windows System Tray at user logon.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>{triggerUserLine}
      <Delay>PT5S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">{principalUserLine}
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escapedCommand}</Command>
      <Arguments>--tray</Arguments>
      <WorkingDirectory>{escapedWorkingDir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
""";
    }

    public static bool IsEnabled()
    {
        if (!OperatingSystem.IsWindows())
            return false;

        var (exitCode, _, _) = RunSchtasks(["/Query", "/TN", TaskName]);
        return exitCode == 0;
    }

    public static bool SetEnabled(bool enabled, string? exePath = null) =>
        SetEnabledDetailed(enabled, exePath).Success;

    internal static AutoStartOperationResult SetEnabledDetailed(bool enabled, string? exePath = null)
    {
        if (!OperatingSystem.IsWindows())
            return new(false, false, "Task Scheduler auto-start is supported on Windows only.");

        CleanupLegacyRunKey();

        if (!enabled)
        {
            if (!IsEnabled())
                return new(true, false, "Boot auto-start disabled.");

            var (delCode, _, delErr) = RunSchtasks(["/Delete", "/TN", TaskName, "/F"]);
            var stillExists = IsEnabled();
            if (delCode == 0 || !stillExists)
                return new(true, false, "Windows Task Scheduler auto-start task removed.");

            var detail = string.IsNullOrWhiteSpace(delErr)
                ? "Administrator privileges may be required to remove the FoshepticAutoStart task."
                : delErr.Trim();
            return new(false, stillExists, detail);
        }

        var targetExe = string.IsNullOrWhiteSpace(exePath) ? Environment.ProcessPath : exePath;
        if (string.IsNullOrWhiteSpace(targetExe))
            return new(false, IsEnabled(), "Could not resolve Fosheptic executable path.");

        var cleanExe = targetExe.Trim().Trim('"');
        var xml = BuildTaskXml(cleanExe);
        var tempXmlPath = Path.Combine(Path.GetTempPath(), $"fosheptic-autostart-{Guid.NewGuid():N}.xml");
        try
        {
            File.WriteAllText(tempXmlPath, xml, Encoding.Unicode);
            var (createCode, stdout, stderr) = RunSchtasks(["/Create", "/TN", TaskName, "/XML", tempXmlPath, "/F"]);
            if (createCode == 0 && IsEnabled())
                return new(true, true, "Windows Task Scheduler logon task (HighestAvailable) enabled.");

            // Direct CLI fallback if XML import fails on a localized or strict host configuration.
            var trCommand = BuildStartupCommand(cleanExe);
            var (cliCode, cliOut, cliErr) = RunSchtasks(["/Create", "/TN", TaskName, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F", "/TR", trCommand]);
            if (cliCode == 0 && IsEnabled())
                return new(true, true, "Windows Task Scheduler logon task (HighestAvailable CLI fallback) enabled.");

            var detail = !string.IsNullOrWhiteSpace(cliErr) ? cliErr
                : !string.IsNullOrWhiteSpace(cliOut) ? cliOut
                : !string.IsNullOrWhiteSpace(stderr) ? stderr
                : stdout;
            var actualEnabled = IsEnabled();
            return new(false, actualEnabled, string.IsNullOrWhiteSpace(detail)
                ? $"schtasks.exe failed with exit code {createCode}/{cliCode} (Administrator privileges required)."
                : detail.Trim());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new(false, IsEnabled(), ex.Message);
        }
        finally
        {
            if (File.Exists(tempXmlPath))
            {
                try { File.Delete(tempXmlPath); } catch { }
            }
        }
    }

    internal static void CleanupLegacyRunKey()
    {
        if (!OperatingSystem.IsWindows())
            return;

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(LegacyRunSubKeyPath, writable: true);
            key?.DeleteValue(LegacyValueName, throwOnMissingValue: false);
        }
        catch
        {
            // Best-effort cleanup of legacy HKCU Run entry.
        }
    }

    private static string ResolveCurrentUserId()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (!string.IsNullOrWhiteSpace(identity?.Name))
                return identity.Name;
        }
        catch
        {
            // Fallback to environment variables.
        }

        var domain = Environment.UserDomainName;
        var user = Environment.UserName;
        if (!string.IsNullOrWhiteSpace(domain) && !string.IsNullOrWhiteSpace(user))
            return $"{domain}\\{user}";
        return user ?? string.Empty;
    }

    private static (int ExitCode, string StdOut, string StdErr) RunSchtasks(IReadOnlyList<string> args)
    {
        var systemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var schtasksPath = Path.Combine(systemDir, "schtasks.exe");
        if (!File.Exists(schtasksPath))
            return (-1, string.Empty, "schtasks.exe not found in System32.");

        try
        {
            var psi = new ProcessStartInfo(schtasksPath)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = systemDir
            };
            foreach (var arg in args)
                psi.ArgumentList.Add(arg);

            using var proc = Process.Start(psi);
            if (proc is null)
                return (-1, string.Empty, "Failed to start schtasks.exe.");

            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(8000))
            {
                try { proc.Kill(); } catch { }
                return (-1, string.Empty, "schtasks.exe timed out.");
            }

            return (proc.ExitCode, stdoutTask.GetAwaiter().GetResult(), stderrTask.GetAwaiter().GetResult());
        }
        catch (Exception ex) when (ex is Win32Exception or IOException)
        {
            return (-1, string.Empty, ex.Message);
        }
    }
}
