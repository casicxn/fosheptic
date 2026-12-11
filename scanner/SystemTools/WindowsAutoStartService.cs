using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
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
    private const int TaskTriggerLogon = 9;
    private const int TaskActionExec = 0;
    private const int TaskLogonInteractiveToken = 3;
    private const int TaskRunLevelHighest = 1;
    private const int TaskInstancesIgnoreNew = 2;
    private const int TaskCreateOrUpdate = 6;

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
      <Enabled>true</Enabled>
      <Delay>PT5S</Delay>{triggerUserLine}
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

        if (TryQueryTaskViaCom(out var exists, out _))
            return exists;

        var (exitCode, _, _) = RunSchtasks(["/Query", "/TN", TaskName]);
        return exitCode == 0;
    }

    internal static string GetStatusSummary(bool turkish)
    {
        if (!OperatingSystem.IsWindows())
            return turkish ? "Task Scheduler görevi yok" : "No Task Scheduler task";

        var enabled = TryQueryTaskViaCom(out var exists, out var commandPath)
            ? exists
            : RunSchtasks(["/Query", "/TN", TaskName]).ExitCode == 0;

        if (!enabled)
            return turkish ? "Task Scheduler görevi yok" : "No Task Scheduler task";

        var exeName = !string.IsNullOrWhiteSpace(commandPath)
            ? Path.GetFileName(commandPath.Trim().Trim('"'))
            : string.Empty;

        if (string.IsNullOrWhiteSpace(exeName))
            return turkish ? $"Task Scheduler aktif ({TaskName})" : $"Task Scheduler active ({TaskName})";

        return turkish
            ? $"Task Scheduler aktif ({TaskName} · {exeName})"
            : $"Task Scheduler active ({TaskName} · {exeName})";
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
            if (TryDeleteTaskViaCom(out var comDelErr))
            {
                if (!IsEnabled())
                    return new(true, false, "Windows Task Scheduler auto-start task removed.");
            }

            if (!IsEnabled())
                return new(true, false, "Boot auto-start disabled.");

            var (delCode, _, delErr) = RunSchtasks(["/Delete", "/TN", TaskName, "/F"]);
            var stillExists = IsEnabled();
            if (delCode == 0 || !stillExists)
                return new(true, false, "Windows Task Scheduler auto-start task removed.");

            var detail = !string.IsNullOrWhiteSpace(delErr)
                ? delErr.Trim()
                : (!string.IsNullOrWhiteSpace(comDelErr)
                    ? comDelErr
                    : "Administrator privileges may be required to remove the FoshepticAutoStart task.");
            return new(false, stillExists, detail);
        }

        var targetExe = string.IsNullOrWhiteSpace(exePath) ? Environment.ProcessPath : exePath;
        if (string.IsNullOrWhiteSpace(targetExe))
            return new(false, IsEnabled(), "Could not resolve Fosheptic executable path.");

        var cleanExe = targetExe.Trim().Trim('"');
        if (cleanExe.Any(char.IsControl))
            return new(false, IsEnabled(), "Executable path contains invalid control characters.");

        // 1. Primary path: native Schedule.Service COM API (locale-independent, no child process needed)
        if (TryCreateTaskViaCom(cleanExe, out var comCreateErr))
            return new(true, true, "Windows Task Scheduler logon task (HighestAvailable) enabled.");

        // 2. Fallback path: pinned System32 schtasks.exe + UTF-16 XML
        var xml = BuildTaskXml(cleanExe);
        var tempXmlPath = Path.Combine(Path.GetTempPath(), $"fosheptic-autostart-{Guid.NewGuid():N}.xml");
        try
        {
            File.WriteAllText(tempXmlPath, xml, Encoding.Unicode);
            var (createCode, stdout, stderr) = RunSchtasks(["/Create", "/TN", TaskName, "/XML", tempXmlPath, "/F"]);
            if (createCode == 0)
                return new(true, true, "Windows Task Scheduler logon task (HighestAvailable) enabled.");

            var cliDetail = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
            var detail = !string.IsNullOrWhiteSpace(cliDetail)
                ? cliDetail.Trim()
                : (!string.IsNullOrWhiteSpace(comCreateErr)
                    ? comCreateErr
                    : $"schtasks.exe failed with exit code {createCode} (Administrator privileges required).");
            return new(false, IsEnabled(), detail);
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

    internal static bool TryQueryTaskViaCom(out bool exists, out string? commandPath)
    {
        exists = false;
        commandPath = null;
        if (!OperatingSystem.IsWindows())
            return false;

        object? service = null;
        object? rootFolder = null;
        object? task = null;
        object? def = null;
        object? actions = null;
        object? firstAction = null;

        try
        {
            if (!TryConnectScheduleService(out service, out rootFolder))
                return false;

            try
            {
                task = InvokeComMethod(rootFolder!, "GetTask", TaskName);
            }
            catch (Exception ex) when (IsComNotFound(ex))
            {
                exists = false;
                commandPath = null;
                return true;
            }

            if (task is null)
            {
                exists = false;
                return true;
            }

            exists = true;
            try
            {
                def = GetComProperty(task, "Definition");
                if (def is not null)
                {
                    actions = GetComProperty(def, "Actions");
                    if (actions is not null)
                    {
                        firstAction = actions.GetType().InvokeMember(
                            "Item",
                            BindingFlags.GetProperty,
                            null,
                            actions,
                            [1]);
                        if (firstAction is not null)
                            commandPath = GetComProperty(firstAction, "Path")?.ToString();
                    }
                }
            }
            catch
            {
                // Best-effort command path extraction.
            }

            return true;
        }
        catch
        {
            exists = false;
            commandPath = null;
            return false;
        }
        finally
        {
            ReleaseCom(firstAction);
            ReleaseCom(actions);
            ReleaseCom(def);
            ReleaseCom(task);
            ReleaseCom(rootFolder);
            ReleaseCom(service);
        }
    }

    internal static bool TryCreateTaskViaCom(string cleanExe, out string? error)
    {
        error = null;
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(cleanExe))
        {
            error = "Task Scheduler COM API unavailable.";
            return false;
        }

        object? service = null;
        object? rootFolder = null;
        object? taskDef = null;
        object? regInfo = null;
        object? principal = null;
        object? settings = null;
        object? triggers = null;
        object? trigger = null;
        object? actions = null;
        object? action = null;
        object? registered = null;

        try
        {
            if (!TryConnectScheduleService(out service, out rootFolder))
            {
                error = "Could not connect to Schedule.Service COM API.";
                return false;
            }

            taskDef = InvokeComMethod(service!, "NewTask", 0);
            if (taskDef is null)
            {
                error = "Schedule.Service NewTask returned null.";
                return false;
            }

            var userId = ResolveCurrentUserId();

            regInfo = GetComProperty(taskDef, "RegistrationInfo");
            if (regInfo is not null)
                SetComProperty(regInfo, "Description", "Starts Fosheptic minimized to the Windows System Tray at user logon.");

            principal = GetComProperty(taskDef, "Principal");
            if (principal is not null)
            {
                SetComProperty(principal, "LogonType", TaskLogonInteractiveToken);
                SetComProperty(principal, "RunLevel", TaskRunLevelHighest);
                if (!string.IsNullOrWhiteSpace(userId))
                    SetComProperty(principal, "UserId", userId);
            }

            settings = GetComProperty(taskDef, "Settings");
            if (settings is not null)
            {
                SetComProperty(settings, "Enabled", true);
                SetComProperty(settings, "DisallowStartIfOnBatteries", false);
                SetComProperty(settings, "StopIfGoingOnBatteries", false);
                SetComProperty(settings, "ExecutionTimeLimit", "PT0S");
                SetComProperty(settings, "StartWhenAvailable", true);
                SetComProperty(settings, "MultipleInstances", TaskInstancesIgnoreNew);
            }

            triggers = GetComProperty(taskDef, "Triggers");
            if (triggers is not null)
            {
                trigger = InvokeComMethod(triggers, "Create", TaskTriggerLogon);
                if (trigger is not null)
                {
                    SetComProperty(trigger, "Enabled", true);
                    SetComProperty(trigger, "Delay", "PT5S");
                    if (!string.IsNullOrWhiteSpace(userId))
                        SetComProperty(trigger, "UserId", userId);
                }
            }

            actions = GetComProperty(taskDef, "Actions");
            if (actions is not null)
            {
                action = InvokeComMethod(actions, "Create", TaskActionExec);
                if (action is not null)
                {
                    SetComProperty(action, "Path", cleanExe);
                    SetComProperty(action, "Arguments", "--tray");
                    var workingDir = Path.GetDirectoryName(cleanExe);
                    if (!string.IsNullOrWhiteSpace(workingDir))
                        SetComProperty(action, "WorkingDirectory", workingDir);
                }
            }

            registered = InvokeComMethod(
                rootFolder!,
                "RegisterTaskDefinition",
                TaskName,
                taskDef,
                TaskCreateOrUpdate,
                null,
                null,
                TaskLogonInteractiveToken,
                null);

            return registered is not null;
        }
        catch (Exception ex)
        {
            error = UnwrapComException(ex).Message;
            return false;
        }
        finally
        {
            ReleaseCom(registered);
            ReleaseCom(action);
            ReleaseCom(actions);
            ReleaseCom(trigger);
            ReleaseCom(triggers);
            ReleaseCom(settings);
            ReleaseCom(principal);
            ReleaseCom(regInfo);
            ReleaseCom(taskDef);
            ReleaseCom(rootFolder);
            ReleaseCom(service);
        }
    }

    internal static bool TryDeleteTaskViaCom(out string? error)
    {
        error = null;
        if (!OperatingSystem.IsWindows())
        {
            error = "Task Scheduler COM API unavailable.";
            return false;
        }

        object? service = null;
        object? rootFolder = null;

        try
        {
            if (!TryConnectScheduleService(out service, out rootFolder))
            {
                error = "Could not connect to Schedule.Service COM API.";
                return false;
            }

            try
            {
                _ = InvokeComMethod(rootFolder!, "DeleteTask", TaskName, 0);
                return true;
            }
            catch (Exception ex) when (IsComNotFound(ex))
            {
                return true;
            }
        }
        catch (Exception ex)
        {
            error = UnwrapComException(ex).Message;
            return false;
        }
        finally
        {
            ReleaseCom(rootFolder);
            ReleaseCom(service);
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

    private static bool TryConnectScheduleService(out object? service, out object? rootFolder)
    {
        service = null;
        rootFolder = null;

        var serviceType = Type.GetTypeFromProgID("Schedule.Service");
        if (serviceType is null)
            return false;

        service = Activator.CreateInstance(serviceType);
        if (service is null)
            return false;

        _ = InvokeComMethod(service, "Connect");
        rootFolder = InvokeComMethod(service, "GetFolder", @"\");
        if (rootFolder is null)
        {
            ReleaseCom(service);
            service = null;
            return false;
        }

        return true;
    }

    private static object? InvokeComMethod(object target, string methodName, params object?[] args) =>
        target.GetType().InvokeMember(methodName, BindingFlags.InvokeMethod, null, target, args);

    private static object? GetComProperty(object target, string propertyName) =>
        target.GetType().InvokeMember(propertyName, BindingFlags.GetProperty, null, target, null);

    private static void SetComProperty(object target, string propertyName, object? value) =>
        _ = target.GetType().InvokeMember(propertyName, BindingFlags.SetProperty, null, target, [value]);

    private static Exception UnwrapComException(Exception ex) =>
        ex is TargetInvocationException tie && tie.InnerException is not null ? tie.InnerException : ex;

    private static bool IsComNotFound(Exception ex)
    {
        var inner = UnwrapComException(ex);
        return inner is FileNotFoundException or DirectoryNotFoundException ||
               (inner is COMException com && unchecked((uint)com.HResult) == 0x80070002);
    }

    private static void ReleaseCom(object? obj)
    {
        if (obj is null) return;
        try
        {
            if (Marshal.IsComObject(obj))
                Marshal.FinalReleaseComObject(obj);
        }
        catch
        {
            // Ignore COM release failures.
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
