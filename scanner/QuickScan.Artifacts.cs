using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    private const int ArtifactLimit = 40;
    private const int ArtifactEnumerationLimit = 256;

    // Registry enumeration uses bounded native buffers and does not read command data.
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RegEnumKeyEx(Microsoft.Win32.SafeHandles.SafeRegistryHandle key, uint index,
        StringBuilder name, ref uint length, IntPtr reserved, IntPtr className, IntPtr classLength, IntPtr lastWrite);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RegEnumValue(Microsoft.Win32.SafeHandles.SafeRegistryHandle key, uint index,
        StringBuilder name, ref uint length, IntPtr reserved, IntPtr type, IntPtr data, IntPtr dataLength);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RegQueryValueEx(Microsoft.Win32.SafeHandles.SafeRegistryHandle key, string name,
        IntPtr reserved, out uint type, byte[] data, ref uint length);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int RegQueryInfoKey(Microsoft.Win32.SafeHandles.SafeRegistryHandle key,
        IntPtr lpClass, IntPtr lpcchClass, IntPtr lpReserved, IntPtr lpcSubKeys, IntPtr lpcbMaxSubKeyLen,
        IntPtr lpcbMaxClassLen, IntPtr lpcValues, IntPtr lpcbMaxValueNameLen, IntPtr lpcbMaxValueLen,
        IntPtr lpcbSecurityDescriptor, out long lpftLastWriteTime);

    internal static DateTimeOffset? TryGetRegistryLastWriteTime(RegistryKey key)
    {
        try
        {
            if (RegQueryInfoKey(key.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out var ft) == 0 && ft > 0)
            {
                var dto = new DateTimeOffset(DateTime.FromFileTimeUtc(ft));
                return dto <= DateTimeOffset.UtcNow ? dto : null;
            }
        }
        catch (Exception e) when (e is ArgumentOutOfRangeException or ObjectDisposedException) { }
        return null;
    }

    private static IEnumerable<string> ArtifactNames(RegistryKey key, bool values, CancellationToken token, Action markLimited)
    {
        for (uint i = 0; i <= ArtifactEnumerationLimit; i++)
        {
            token.ThrowIfCancellationRequested();
            if (i == ArtifactEnumerationLimit) { markLimited(); yield break; }
            var buffer = new StringBuilder(1025);
            uint length = 1024;
            var code = values ? RegEnumValue(key.Handle, i, buffer, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) :
                RegEnumKeyEx(key.Handle, i, buffer, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (code == 259) yield break; // ERROR_NO_MORE_ITEMS
            if (code == 234) { markLimited(); continue; } // ERROR_MORE_DATA
            if (code != 0) { markLimited(); yield break; }
            yield return buffer.ToString();
        }
    }

    private static Task<Collection> BamDamEvidence(CancellationToken token)
    {
        const int bamDamLimit = 80;
        var candidates = new List<(int Tier, DateTimeOffset Time, Evidence Item)>();
        var limited = false;
        var found = false;
        foreach (var (path, provenance) in new[] {
            (@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings", "windows-bam-registry"),
            (@"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings", "windows-dam-registry") })
        {
            try
            {
                using var root = Registry.LocalMachine.OpenSubKey(path);
                if (root is null) { limited = true; continue; }
                found = true;
                foreach (var sid in ArtifactNames(root, false, token, () => limited = true))
                {
                    using var user = root.OpenSubKey(sid);
                    if (user is null) { limited = true; continue; }
                    for (uint i = 0; i < 1024; i++)
                    {
                        token.ThrowIfCancellationRequested();
                        var buffer = new StringBuilder(1025);
                        uint length = 1024;
                        var code = RegEnumValue(user.Handle, i, buffer, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                        if (code == 259) break;
                        if (code == 234) { limited = true; continue; }
                        if (code != 0) { limited = true; break; }
                        var pathName = buffer.ToString();
                        var index = pathName.LastIndexOf('\\');
                        if (index < 0) continue; // Ignore non-path bookkeeping values.
                        var name = SafeName(pathName[(index + 1)..]);
                        if (name is null || !IsBamDamExtension(name)) continue;
                        var data = new byte[64];
                        uint size = (uint)data.Length;
                        var result = RegQueryValueEx(user.Handle, pathName, IntPtr.Zero, out var type, data, ref size);
                        if (result != 0 || type != 3 || size < 8) { limited = true; continue; }
                        var time = ArtifactParsing.FileTime(data.AsSpan(0, 8));
                        if (time is null) { limited = true; continue; }
                        var fullPath = pathName.Length <= 512 && !pathName.Any(char.IsControl) ? pathName : null;
                        var tier = FileHeuristics.GetArtifactPriorityTier(name, fullPath);
                        candidates.Add((tier, time.Value, new("windows-bam-dam", "collected", "execution-record")
                        {
                            Name = name, Provenance = provenance, ObservedAt = time, FullPath = fullPath
                        }));
                    }
                }
            }
            catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or System.IO.IOException) { limited = true; }
        }

        var ordered = candidates
            .OrderBy(c => c.Tier)
            .ThenByDescending(c => c.Time)
            .Select(c => c.Item)
            .Take(bamDamLimit)
            .ToList();
        if (candidates.Count > bamDamLimit)
            return Task.FromResult(new Collection("limited", ordered, "record_limit"));

        // BAM/DAM are incomplete, version-dependent execution metadata, not proof of execution.
        return Task.FromResult(!found && ordered.Count == 0 ? new Collection("unavailable", ordered, "source_missing") :
            new Collection("limited", ordered, limited ? "source_error" : "scope_limited"));
    }

    private static bool IsBamDamExtension(string name)
    {
        var ext = System.IO.Path.GetExtension(name);
        return ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".bat", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".scr", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".com", StringComparison.OrdinalIgnoreCase);
    }

    private static Task<Collection> UsbHistoryEvidence(CancellationToken token)
    {
        const int usbLimit = 80;
        var records = new List<Evidence>();
        var limited = false;
        var usbStorMap = new Dictionary<string, (string? Friendly, DateTimeOffset? First, DateTimeOffset? Last, DateTimeOffset? Write)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var storRoot = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\USBSTOR");
            if (storRoot is not null)
            {
                foreach (var storClass in ArtifactNames(storRoot, false, token, () => limited = true))
                {
                    using var storInstances = storRoot.OpenSubKey(storClass);
                    if (storInstances is null) continue;
                    foreach (var storSerial in ArtifactNames(storInstances, false, token, () => limited = true))
                    {
                        token.ThrowIfCancellationRequested();
                        var amp = storSerial.IndexOf('&');
                        var keySerial = amp > 0 ? storSerial[..amp] : storSerial;
                        if (string.IsNullOrWhiteSpace(keySerial)) continue;
                        try
                        {
                            using var storInstance = storInstances.OpenSubKey(storSerial);
                            if (storInstance is null) continue;
                            var friendly = CleanUsbRegText(storInstance.GetValue("FriendlyName") as string);
                            var first = TryGetDevicePropertyFileTime(storInstance, "0064");
                            var last = TryGetDevicePropertyFileTime(storInstance, "0066") ?? TryGetDevicePropertyFileTime(storInstance, "0067");
                            var write = TryGetRegistryLastWriteTime(storInstance);
                            usbStorMap.TryAdd(keySerial, (friendly, first, last, write));
                        }
                        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or System.IO.IOException) { }
                    }
                }
            }
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or System.IO.IOException) { }

        try
        {
            CollectPciDmaDevices(records, usbLimit, ref limited, token);
            using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\USB");
            if (root is null && records.Count == 0) return Task.FromResult(new Collection("unavailable", records, "source_missing"));
            if (root is not null)
            foreach (var deviceClass in ArtifactNames(root, false, token, () => limited = true))
            {
                var deviceId = ArtifactParsing.UsbId(deviceClass);
                if (deviceId is null) continue;
                using var instances = root.OpenSubKey(deviceClass);
                if (instances is null) { limited = true; continue; }
                foreach (var serial in ArtifactNames(instances, false, token, () => limited = true))
                {
                    token.ThrowIfCancellationRequested();
                    if (records.Count == usbLimit) return Task.FromResult(new Collection("limited", records, "record_limit"));
                    string? friendlyName = null, deviceDesc = null, devClass = null, service = null;
                    DateTimeOffset? usbFirst = null, usbLast = null, usbWrite = null;
                    try
                    {
                        using var instance = instances.OpenSubKey(serial);
                        if (instance is not null)
                        {
                            friendlyName = CleanUsbRegText(instance.GetValue("FriendlyName") as string);
                            deviceDesc = CleanUsbRegText(instance.GetValue("DeviceDesc") as string);
                            devClass = CleanUsbRegText(instance.GetValue("Class") as string);
                            service = CleanUsbRegText(instance.GetValue("Service") as string);
                            usbFirst = TryGetDevicePropertyFileTime(instance, "0064");
                            usbLast = TryGetDevicePropertyFileTime(instance, "0066") ?? TryGetDevicePropertyFileTime(instance, "0067");
                            usbWrite = TryGetRegistryLastWriteTime(instance);
                        }
                    }
                    catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or System.IO.IOException) { }

                    var serialAmp = serial.IndexOf('&');
                    var serialPrefix = serialAmp > 0 ? serial[..serialAmp] : serial;
                    var hasStor = usbStorMap.TryGetValue(serial, out var stor) ||
                        (!string.IsNullOrEmpty(serialPrefix) && usbStorMap.TryGetValue(serialPrefix, out stor));
                    var isUsbStor = string.Equals(service, "USBSTOR", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(devClass, "DiskDrive", StringComparison.OrdinalIgnoreCase) ||
                        (string.Equals(devClass, "USB", StringComparison.OrdinalIgnoreCase) && hasStor);
                    var deviceType = isUsbStor ? "USB Yığın Depolama (Flash/Disk)"
                        : string.Equals(devClass, "HIDClass", StringComparison.OrdinalIgnoreCase) ||
                          service?.ToLowerInvariant() is "hidusb" or "mouhid" or "kbdhid" ? "HID Giriş / Fare-Klavye-Makro"
                        : string.Equals(devClass, "WPD", StringComparison.OrdinalIgnoreCase) ? "MTP / Taşınabilir Cihaz"
                        : string.Equals(devClass, "Net", StringComparison.OrdinalIgnoreCase) ? "USB Ağ / Ethernet Adaptörü"
                        : string.Equals(service, "usbccgp", StringComparison.OrdinalIgnoreCase) ? "Bileşik USB Aygıtı"
                        : devClass ?? service ?? "USB Aygıtı";

                    var firstConnect = stor.First ?? usbFirst;
                    var lastSeen = stor.Last ?? usbLast ?? stor.Write ?? usbWrite;
                    var observed = lastSeen ?? firstConnect;
                    var label = friendlyName ?? stor.Friendly ?? deviceDesc;
                    var summary = new StringBuilder($"[{deviceType}]");
                    if (label is not null) summary.Append(' ').Append(label);
                    var timeParts = new List<string>(2);
                    if (firstConnect is { } fc) timeParts.Add($"İlk bağlanma: {fc.ToUniversalTime():yyyy-MM-dd HH:mm} UTC");
                    if (lastSeen is { } ls) timeParts.Add($"Son görülme: {ls.ToUniversalTime():yyyy-MM-dd HH:mm} UTC");
                    if (timeParts.Count > 0) summary.Append(" · ").Append(string.Join(" | ", timeParts));
                    var fullSummary = summary.ToString();
                    if (fullSummary.Length > 512) fullSummary = fullSummary[..512];

                    // The instance key is never sent: it commonly contains a serial number.
                    records.Add(new("windows-usb-history", "collected", "usb-device")
                    {
                        Name = deviceId,
                        ObservedAt = observed,
                        RelatedName = firstConnect?.ToUniversalTime().ToString("O", System.Globalization.CultureInfo.InvariantCulture),
                        FullPath = fullSummary,
                        Provenance = "windows-usb-registry"
                    });
                }
            }
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or System.IO.IOException)
        { return Task.FromResult(new Collection("limited", records, "source_error")); }
        return Task.FromResult(new Collection("limited", records, limited ? "query_limit" : "scope_limited"));
    }

    private static void CollectPciDmaDevices(List<Evidence> records, int usbLimit, ref bool limited, CancellationToken token)
    {
        // Known FPGA / PCIe DMA chipset vendor IDs & firmware tokens
        string[] dmaTokens = ["pcileech", "screamer", "captaindama", "captaindma", "lurker", "enigmax1", "raptordma", "m2dma", "ft601", "ftd3xx", "kmbox", "xilinx"];
        string[] fpgaVendors = ["VEN_10EE", "VEN_1172", "VEN_1204", "VEN_10B5"];
        var added = 0;
        var localLimited = false;
        try
        {
            using var pciRoot = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\PCI");
            if (pciRoot is null) return;
            foreach (var pciKey in ArtifactNames(pciRoot, false, token, () => localLimited = true))
            {
                token.ThrowIfCancellationRequested();
                if (added >= 10 || records.Count >= usbLimit) break;
                var isFpgaVendor = fpgaVendors.Any(v => pciKey.Contains(v, StringComparison.OrdinalIgnoreCase));
                using var instances = pciRoot.OpenSubKey(pciKey);
                if (instances is null) continue;
                foreach (var instName in ArtifactNames(instances, false, token, () => localLimited = true))
                {
                    token.ThrowIfCancellationRequested();
                    if (added >= 10 || records.Count >= usbLimit) break;
                    try
                    {
                        using var inst = instances.OpenSubKey(instName);
                        if (inst is null) continue;
                        var friendly = CleanUsbRegText(inst.GetValue("FriendlyName") as string);
                        var desc = CleanUsbRegText(inst.GetValue("DeviceDesc") as string);
                        var svc = CleanUsbRegText(inst.GetValue("Service") as string);
                        var combinedText = $"{pciKey} {friendly} {desc} {svc}";
                        var hasDmaToken = dmaTokens.Any(t => combinedText.Contains(t, StringComparison.OrdinalIgnoreCase));
                        if (!isFpgaVendor && !hasDmaToken) continue;

                        var venIdx = pciKey.IndexOf("VEN_", StringComparison.OrdinalIgnoreCase);
                        var devIdx = pciKey.IndexOf("DEV_", StringComparison.OrdinalIgnoreCase);
                        var shortId = venIdx >= 0 && devIdx >= 0 && venIdx + 8 <= pciKey.Length && devIdx + 8 <= pciKey.Length
                            ? $"{pciKey.Substring(venIdx, 8).ToUpperInvariant()} {pciKey.Substring(devIdx, 8).ToUpperInvariant()}"
                            : SafeName(svc ?? friendly ?? "PCIe-DMA") ?? "PCIe-DMA";
                        var firstSeen = TryGetDevicePropertyFileTime(inst, "0064");
                        var lastSeen = TryGetDevicePropertyFileTime(inst, "0066") ?? TryGetRegistryLastWriteTime(inst);
                        var summary = $"[PCIe DMA / FPGA Donanımı] {friendly ?? desc ?? pciKey}" +
                            (svc is null ? "" : $" (Service: {svc})");
                        if (summary.Length > 512) summary = summary[..512];
                        records.Add(new("windows-usb-history", "collected", "dma-pcie-device")
                        {
                            Name = SafeName(shortId) ?? "PCIe-DMA",
                            ObservedAt = lastSeen ?? firstSeen,
                            FullPath = summary,
                            Provenance = "windows-pci-dma-registry"
                        });
                        added++;
                        break;
                    }
                    catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or System.IO.IOException) { }
                }
            }
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or System.IO.IOException) { }
        finally
        {
            if (localLimited) limited = true;
        }
    }

    private static DateTimeOffset? TryGetDevicePropertyFileTime(RegistryKey instanceKey, string propertyId)
    {
        try
        {
            using var propKey = instanceKey.OpenSubKey($@"Properties\{{83da6326-97a6-4088-9453-a1923f573b29}}\{propertyId}");
            if (propKey?.GetValue(null) is byte[] { Length: >= 8 } bytes)
                return ArtifactParsing.FileTime(bytes);
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or System.IO.IOException) { }
        return null;
    }

    private static string? CleanUsbRegText(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var text = value.Trim();
        if (text.StartsWith('@') || text.Contains(".inf,", StringComparison.OrdinalIgnoreCase))
        {
            var semi = text.LastIndexOf(';');
            if (semi >= 0 && semi + 1 < text.Length) text = text[(semi + 1)..].Trim();
        }
        var sb = new StringBuilder(Math.Min(text.Length, 160));
        foreach (var c in text)
        {
            if (!char.IsControl(c)) sb.Append(c);
            if (sb.Length >= 160) break;
        }
        var cleaned = sb.ToString().Trim();
        return cleaned.Length > 0 ? cleaned : null;
    }

    private static Task<Collection> AutorunEvidence(CancellationToken token)
    {
        var records = new List<Evidence>();
        var limited = false;
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        foreach (var suffix in new[] { "Run", "RunOnce" })
        {
            try
            {
                using var key = hive.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\" + suffix);
                if (key is null) continue;
                foreach (var ignoredName in ArtifactNames(key, true, token, () => limited = true))
                {
                    if (records.Count == ArtifactLimit) return Task.FromResult(new Collection("limited", records, "record_limit"));
                    var data = new byte[4096];
                    uint size = (uint)data.Length;
                    var result = RegQueryValueEx(key.Handle, ignoredName, IntPtr.Zero, out var type, data, ref size);
                    if (result != 0 || (type != 1 && type != 2) || size > data.Length || size % 2 != 0) { limited = true; continue; }
                    var command = Encoding.Unicode.GetString(data, 0, (int)size).TrimEnd('\0');
                    var name = ArtifactParsing.ExecutableName(command);
                    if (name is null) { limited = true; continue; }
                    // Only an unambiguous executable basename is transmitted, never arguments or paths.
                    records.Add(new("windows-autoruns", "collected", "autorun-entry") { Name = name, Provenance = "windows-run-registry" });
                }
            }
            catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or System.IO.IOException) { limited = true; }
        }
        return Task.FromResult(new Collection("limited", records, limited ? "source_error" : "scope_limited"));
    }

    private static Task<Collection> PowerShellMetadataEvidence(CancellationToken token)
    {
        const string queryText = "*[System[(EventID=4104) and TimeCreated[timediff(@SystemTime)<=86400000]]]";
        var records = new List<Evidence>();
        try
        {
            var query = new EventLogQuery("Microsoft-Windows-PowerShell/Operational", PathType.LogName, queryText) { ReverseDirection = true };
            using var reader = new EventLogReader(query) { BatchSize = 8 };
            for (var i = 0; i < 33; i++)
            {
                token.ThrowIfCancellationRequested();
                using var record = reader.ReadEvent(TimeSpan.FromMilliseconds(150));
                if (record is null) break;
                if (i == 32) return Task.FromResult(new Collection("limited", records, "record_limit"));
                // Do not access Properties, XML, formatted message, script text, or command lines.
                records.Add(new("powershell-metadata", "collected", "script-block") {
                    ObservedAt = record.TimeCreated?.ToUniversalTime(), Provenance = "windows-powershell-event-log" });
            }
        }
        catch (EventLogException e)
        { return Task.FromResult(new Collection("unavailable", records, e is EventLogNotFoundException ? "source_missing" : "source_error")); }
        return Task.FromResult(new Collection("limited", records, "scope_limited"));
    }
}
