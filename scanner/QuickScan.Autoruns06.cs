using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.CSharp.RuntimeBinder;
using Microsoft.Win32;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    private static Task<Collection> AutorunEvidence06(CancellationToken token)
    {
        var records = new List<Evidence>();
        var limited = false;
        void Add(string? command, string provenance, bool pathOnly = false, bool allowUnknown = false)
        {
            token.ThrowIfCancellationRequested();
            if (records.Count >= 40) { limited = true; return; }
            var target = StartupProjection06.Resolve(command, pathOnly);
            if (target is null)
            {
                limited = true;
                if (allowUnknown) records.Add(new("windows-autoruns", "collected", "autorun-entry") { Provenance = provenance });
                return;
            }
            string? signature = null;
            string? fullPath = null;
            if (target.LocalPath is { } path)
            {
                fullPath = path.Length <= 512 && !path.Any(char.IsControl) ? path : null;
                try { signature = FileTrust.Check(path); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException) { limited = true; }
            }
            else limited = true;
            records.Add(new("windows-autoruns", "collected", "autorun-entry") {
                Name = target.Name, LocationClass = target.LocationClass, Signature = signature,
                FullPath = fullPath, Provenance = provenance, ObservedAt = DateTimeOffset.UtcNow
            });
        }

        // Reserve records across source kinds so a busy Run key cannot hide every other kind.
        var runCount = 0;
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        foreach (var suffix in new[] { "Run", "RunOnce" })
        {
            try
            {
                using var key = hive.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\" + suffix);
                if (key is null) continue;
                foreach (var entry in ArtifactNames(key, true, token, () => limited = true))
                {
                    if (runCount >= 8) { limited = true; break; }
                    var command = RegistryText06(key, entry);
                    if (command is null) { limited = true; continue; }
                    var before = records.Count; Add(command, "windows-run-registry"); runCount += records.Count - before;
                }
            }
            catch (Exception error) when (RegistryError06(error)) { limited = true; }
        }

        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (services is not null)
            {
                var count = 0;
                foreach (var entry in ArtifactNames(services, false, token, () => limited = true))
                {
                    if (count >= 12) { limited = true; break; }
                    using var service = services.OpenSubKey(entry);
                    if (service is null) continue;
                    var start = RegistryDword06(service, "Start");
                    if (start is not (0 or 1 or 2)) continue;
                    var command = RegistryText06(service, "ImagePath");
                    var pathOnly = false;
                    using var parameters = service.OpenSubKey("Parameters");
                    var dll = parameters is null ? null : RegistryText06(parameters, "ServiceDll");
                    if (dll is not null) { command = dll; pathOnly = true; }
                    var before = records.Count; Add(command, "windows-services-registry", pathOnly); count += records.Count - before;
                }
            }
        }
        catch (Exception error) when (RegistryError06(error)) { limited = true; }

        object? schedulerObject = null;
        try
        {
            var type = Type.GetTypeFromProgID("Schedule.Service", throwOnError: false);
            if (type is null) limited = true;
            else
            {
                schedulerObject = Activator.CreateInstance(type);
                dynamic scheduler = schedulerObject!;
                scheduler.Connect();
                object rootObject = scheduler.GetFolder("\\");
                var visited = 0; var taskCount = 0; var emitted = 0;
                void Folder(object folderObject, int depth)
                {
                    try
                    {
                        token.ThrowIfCancellationRequested();
                        if (++visited > 8 || depth > 2) { limited = true; return; }
                        dynamic folder = folderObject;
                        object? collectionObject = null;
                        try
                        {
                            collectionObject = folder.GetTasks(1);
                            dynamic tasks = collectionObject;
                            var size = (int)tasks.Count;
                            for (var i = 1; i <= size; i++)
                            {
                                token.ThrowIfCancellationRequested();
                                if (++taskCount > 64 || emitted >= 14) { limited = true; break; }
                                object? taskObject = null, definitionObject = null, actionsObject = null;
                                try
                                {
                                    taskObject = tasks.Item(i); dynamic task = taskObject;
                                    if (!(bool)task.Enabled) continue;
                                    definitionObject = task.Definition; dynamic definition = definitionObject;
                                    actionsObject = definition.Actions; dynamic actions = actionsObject;
                                    var actionCount = Math.Min(4, (int)actions.Count);
                                    for (var j = 1; j <= actionCount && emitted < 14; j++)
                                    {
                                        token.ThrowIfCancellationRequested();
                                        object? actionObject = null;
                                        try
                                        {
                                            actionObject = actions.Item(j); dynamic action = actionObject;
                                            var before = records.Count;
                                            if ((int)action.Type == 0) Add((string?)action.Path, "windows-task-scheduler", true);
                                            else if ((int)action.Type == 5)
                                            {
                                                var classId = (string?)action.ClassId;
                                                if (Guid.TryParse(classId, out var id))
                                                {
                                                    using var handler = Registry.ClassesRoot.OpenSubKey(@"CLSID\" + id.ToString("B") + @"\InprocServer32");
                                                    Add(handler is null ? null : RegistryText06(handler, ""), "windows-task-com-handler", true, false);
                                                }
                                                else limited = true;
                                            }
                                            emitted += records.Count - before;
                                        }
                                        finally { ReleaseCom06(actionObject); }
                                    }
                                }
                                catch (Exception error) when (ComError06(error)) { limited = true; }
                                finally { ReleaseCom06(actionsObject); ReleaseCom06(definitionObject); ReleaseCom06(taskObject); }
                            }
                        }
                        finally { ReleaseCom06(collectionObject); }
                        if (depth >= 2 || visited >= 8 || taskCount >= 64 || emitted >= 14) { limited = true; return; }
                        object? foldersObject = null;
                        try
                        {
                            foldersObject = folder.GetFolders(0); dynamic folders = foldersObject;
                            var size = Math.Min(8 - visited, (int)folders.Count);
                            for (var i = 1; i <= size; i++) Folder(folders.Item(i), depth + 1);
                        }
                        finally { ReleaseCom06(foldersObject); }
                    }
                    finally { ReleaseCom06(folderObject); }
                }
                Folder(rootObject, 0);
            }
        }
        catch (Exception error) when (ComError06(error)) { limited = true; }
        finally { ReleaseCom06(schedulerObject); }

        object? locatorObject = null, serviceObject = null;
        try
        {
            var type = Type.GetTypeFromProgID("WbemScripting.SWbemLocator", throwOnError: false);
            if (type is null) limited = true;
            else
            {
                locatorObject = Activator.CreateInstance(type); dynamic locator = locatorObject!;
                serviceObject = locator.ConnectServer(".", @"root\subscription"); dynamic service = serviceObject;
                var read = 0; var emitted = 0;
                foreach (var query in new[] { "SELECT ExecutablePath FROM CommandLineEventConsumer", "SELECT ScriptingEngine FROM ActiveScriptEventConsumer" })
                {
                    object? resultsObject = null, enumeratorObject = null;
                    try
                    {
                        resultsObject = service.ExecQuery(query, "WQL", 48);
                        enumeratorObject = ((System.Collections.IEnumerable)resultsObject).GetEnumerator();
                        var enumerator = (System.Collections.IEnumerator)enumeratorObject;
                        while (enumerator.MoveNext())
                        {
                            token.ThrowIfCancellationRequested();
                            object? itemObject = enumerator.Current;
                            try
                            {
                                if (++read > 16 || emitted >= 6) { limited = true; break; }
                                dynamic item = itemObject;
                                string? path = query.Contains("ExecutablePath", StringComparison.Ordinal) ? (string?)item.ExecutablePath : null;
                                var before = records.Count; Add(path, "windows-wmi-subscription", true, true); emitted += records.Count - before;
                            }
                            finally { ReleaseCom06(itemObject); }
                        }
                    }
                    finally { ReleaseCom06(enumeratorObject); ReleaseCom06(resultsObject); }
                }
            }
        }
        catch (Exception error) when (ComError06(error)) { limited = true; }
        finally { ReleaseCom06(serviceObject); ReleaseCom06(locatorObject); }

        return Task.FromResult(new Collection("limited", records, records.Count >= 40 ? "record_limit" : limited ? "query_limit" : "scope_limited"));
    }

    private static string? RegistryText06(RegistryKey key, string value)
    {
        var bytes = new byte[4096]; uint length = (uint)bytes.Length;
        var result = RegQueryValueEx(key.Handle, value, IntPtr.Zero, out var type, bytes, ref length);
        return result == 0 && type is 1 or 2 && length <= bytes.Length && length % 2 == 0
            ? Encoding.Unicode.GetString(bytes, 0, (int)length).TrimEnd('\0') : null;
    }
    private static uint? RegistryDword06(RegistryKey key, string value)
    {
        var bytes = new byte[4]; uint length = 4;
        return RegQueryValueEx(key.Handle, value, IntPtr.Zero, out var type, bytes, ref length) == 0 && type == 4 && length == 4
            ? System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(bytes) : null;
    }
    private static bool RegistryError06(Exception error) => error is IOException or UnauthorizedAccessException or System.Security.SecurityException;
    private static bool ComError06(Exception error) => error is COMException or RuntimeBinderException or InvalidCastException or UnauthorizedAccessException or System.Security.SecurityException;
    private static void ReleaseCom06(object? value)
    {
        if (value is null || !Marshal.IsComObject(value)) return;
        try { Marshal.FinalReleaseComObject(value); }
        catch (Exception error) when (error is ArgumentException or InvalidComObjectException) { }
    }
}
