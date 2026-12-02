using System.Buffers.Binary;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    // ── USB FILE ACTIVITY ─────────────────────────────────────────────────────
    // Collects verified evidence of files executed from or transferred via USB drives:
    //   a) LNK files in Recent pointing to proven removable drives
    //   b) Shellbag volume entries for proven removable drive letters
    //   c) SetupAPI log first-install timestamps for USBSTOR devices
    //   d) MountPoints2 entries matching proven removable/USB volume GUIDs or drive letters
    // No file content, documents, or personal data is read.
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeNameForVolumeMountPointW(
        string lpszVolumeMountPoint,
        [Out] StringBuilder lpszVolumeName,
        uint cchBufferLength);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr FindFirstVolumeW([Out] StringBuilder lpszVolumeName, uint cchBufferLength);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindNextVolumeW(IntPtr hFindVolume, [Out] StringBuilder lpszVolumeName, uint cchBufferLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindVolumeClose(IntPtr hFindVolume);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetDriveTypeW(string? lpRootPathName);

    private static Task<Collection> UsbFileActivityEvidence(CancellationToken token)
    {
        var records = new List<Evidence>();
        var limited = false;
        const int limit = 80;

        var fixedDrives = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "C" };
        var removableDrives = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var fixedVolumeGuids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var usbVolumeGuids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var usbMappedDrives = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            var volBuf = new StringBuilder(128);
            foreach (var d in DriveInfo.GetDrives())
            {
                if (string.IsNullOrEmpty(d.Name)) continue;
                var letter = char.ToUpperInvariant(d.Name[0]).ToString();
                if (d.DriveType == DriveType.Removable)
                {
                    removableDrives.Add(letter);
                }
                else if (d.DriveType is DriveType.Fixed or DriveType.CDRom or DriveType.Network or DriveType.Ram)
                {
                    fixedDrives.Add(letter);
                }

                try
                {
                    var root = d.Name.EndsWith('\\') ? d.Name : d.Name + "\\";
                    volBuf.Clear();
                    if (GetVolumeNameForVolumeMountPointW(root, volBuf, (uint)volBuf.Capacity) &&
                        TryExtractBracedGuid(volBuf.ToString(), out var guid))
                    {
                        if (d.DriveType == DriveType.Removable) usbVolumeGuids.Add(guid);
                        else if (d.DriveType is DriveType.Fixed or DriveType.CDRom or DriveType.Network or DriveType.Ram) fixedVolumeGuids.Add(guid);
                    }
                }
                catch { }
            }
        }
        catch { }

        // Enumerate all local volumes (including unlettered EFI/WinRE fixed partitions) via FindFirstVolumeW
        try
        {
            var volName = new StringBuilder(256);
            var hFind = FindFirstVolumeW(volName, (uint)volName.Capacity);
            if (hFind != IntPtr.Zero && hFind != new IntPtr(-1))
            {
                try
                {
                    do
                    {
                        var vPath = volName.ToString();
                        var driveType = GetDriveTypeW(vPath);
                        if (TryExtractBracedGuid(vPath, out var guid))
                        {
                            if (driveType == 2) usbVolumeGuids.Add(guid);
                            else if (driveType is 3 or 4 or 5 or 6) fixedVolumeGuids.Add(guid);
                        }
                        volName.Clear();
                    } while (FindNextVolumeW(hFind, volName, (uint)volName.Capacity));
                }
                finally
                {
                    FindVolumeClose(hFind);
                }
            }
        }
        catch { }

        // Corroborate previously attached USB storage volumes/letters from HKLM\SYSTEM\MountedDevices
        try
        {
            using var mounted = Registry.LocalMachine.OpenSubKey(@"SYSTEM\MountedDevices");
            if (mounted is not null)
            {
                foreach (var valName in mounted.GetValueNames())
                {
                    if (mounted.GetValue(valName) is not byte[] raw || raw.Length < 12) continue;
                    var devId = Encoding.Unicode.GetString(raw);
                    var isUsbBacked = devId.Contains("USBSTOR", StringComparison.OrdinalIgnoreCase) ||
                        devId.Contains("UASPSTOR", StringComparison.OrdinalIgnoreCase) ||
                        devId.Contains("#WPD", StringComparison.OrdinalIgnoreCase) ||
                        devId.Contains("STORAGE#Volume#_??_USBSTOR", StringComparison.OrdinalIgnoreCase);
                    if (!isUsbBacked) continue;

                    if (valName.StartsWith(@"\DosDevices\", StringComparison.OrdinalIgnoreCase) && valName.Length >= 13 &&
                        char.IsAsciiLetter(valName[12]))
                    {
                        var letter = char.ToUpperInvariant(valName[12]).ToString();
                        if (!fixedDrives.Contains(letter)) usbMappedDrives.Add(letter);
                    }
                    else if (valName.StartsWith(@"\??\Volume{", StringComparison.OrdinalIgnoreCase) &&
                        TryExtractBracedGuid(valName, out var guid) &&
                        !fixedVolumeGuids.Contains(guid))
                    {
                        usbVolumeGuids.Add(guid);
                    }
                }
            }
        }
        catch { }

        // a) Recent LNK files — verify Shell Link VolumeID DriveType & removable provenance
        try
        {
            var recent = Environment.GetFolderPath(Environment.SpecialFolder.Recent);
            if (Directory.Exists(recent) && !HasReparsePoint(recent))
            {
                var lnkFiles = Directory.EnumerateFiles(recent, "*.lnk", SearchOption.TopDirectoryOnly)
                    .OrderByDescending(p => { try { return File.GetLastWriteTimeUtc(p); } catch { return DateTime.MinValue; } })
                    .Take(256);

                foreach (var lnk in lnkFiles)
                {
                    token.ThrowIfCancellationRequested();
                    if (records.Count >= limit) { limited = true; break; }
                    if (HasReparsePoint(lnk)) continue;
                    try
                    {
                        using var fs = new FileStream(lnk, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096);
                        if (fs.Length is < 76 or > 65536) continue;
                        var bytes = new byte[(int)Math.Min(fs.Length, 32768)];
                        var read = fs.Read(bytes, 0, bytes.Length);
                        if (read < 4) continue;
                        if (bytes[0] != 0x4C || bytes[1] != 0 || bytes[2] != 0 || bytes[3] != 0) continue;

                        var span = bytes.AsSpan(0, read);
                        var (targetPath, volumeDriveType) = ExtractLnkTargetInfo(span);
                        if (volumeDriveType is 3 or 4 or 5 or 6 || targetPath is null) continue;

                        var targetDrive = char.ToUpperInvariant(targetPath[0]).ToString();

                        var isProvenRemovable = volumeDriveType == 2 ||
                            (volumeDriveType is null && !fixedDrives.Contains(targetDrive) &&
                             (removableDrives.Contains(targetDrive) || usbMappedDrives.Contains(targetDrive)));
                        if (!isProvenRemovable) continue;

                        var linkName = Path.GetFileNameWithoutExtension(lnk);
                        var targetLeaf = Path.GetFileName(targetPath);
                        var candidateName = !string.IsNullOrEmpty(Path.GetExtension(linkName)) || string.IsNullOrEmpty(targetLeaf)
                            ? linkName
                            : targetLeaf;
                        var safeName = SafeName(candidateName.Length <= 100 ? candidateName : candidateName[..100]);
                        if (safeName is null) continue;
                        DateTimeOffset? accessed = null;
                        try { var dt = File.GetLastWriteTimeUtc(lnk); if (dt <= DateTime.UtcNow) accessed = dt; } catch { }
                        records.Add(new("usb-file-activity", "collected", "usb-recent-link")
                        {
                            Name = safeName,
                            ObservedAt = accessed,
                            LocationClass = $"drive-{targetDrive}",
                            FullPath = targetPath.Length <= 512 && !targetPath.Any(char.IsControl) ? targetPath : null,
                            Provenance = "windows-recent-lnk"
                        });
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { limited = true; }
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or DirectoryNotFoundException) { limited = true; }

        // b) Shellbag drive-root volume items (0x20 class) backed by removable/USB drives
        try
        {
            const string shellbagPath = @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU";
            using var bagMru = Registry.CurrentUser.OpenSubKey(shellbagPath);
            if (bagMru is not null && records.Count < limit)
            {
                var seenShellbagDrives = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                ScanShellbags(bagMru, fixedDrives, removableDrives, usbMappedDrives, seenShellbagDrives, records, ref limited, limit, token, 0);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { limited = true; }

        // c) SetupAPI log — USB storage device install events ("Device Install ... USBSTOR" -> "Section start <ts>")
        try
        {
            var setupLog = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", "setupapi.dev.log");
            if (File.Exists(setupLog) && records.Count < limit)
            {
                const int budget = 256 * 1024;
                using var fs = new FileStream(setupLog, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536);
                var start = Math.Max(0, fs.Length - budget);
                fs.Position = start;
                var bytes = new byte[(int)(fs.Length - start)];
                var read = fs.Read(bytes, 0, bytes.Length);
                var lines = Encoding.UTF8.GetString(bytes, 0, read).Split('\n');
                var pendingUsbInstall = false;

                foreach (var line in lines)
                {
                    token.ThrowIfCancellationRequested();
                    if (records.Count >= limit) { limited = true; break; }
                    var trimmed = line.Trim();
                    if (!trimmed.StartsWith(">>>", StringComparison.Ordinal)) continue;

                    if (trimmed.Contains("[Device Install", StringComparison.OrdinalIgnoreCase) &&
                        trimmed.Contains("USBSTOR", StringComparison.OrdinalIgnoreCase))
                    {
                        pendingUsbInstall = true;
                        continue;
                    }

                    const string sectionMarker = "Section start ";
                    var markerIdx = trimmed.IndexOf(sectionMarker, StringComparison.OrdinalIgnoreCase);
                    if (pendingUsbInstall && markerIdx >= 0)
                    {
                        pendingUsbInstall = false;
                        DateTimeOffset? installTime = null;
                        var dateStr = trimmed[(markerIdx + sectionMarker.Length)..].Trim();
                        if (DateTimeOffset.TryParse(dateStr, System.Globalization.CultureInfo.InvariantCulture,
                            System.Globalization.DateTimeStyles.AssumeLocal, out var dt))
                        {
                            var utc = dt.ToUniversalTime();
                            if (utc <= DateTimeOffset.UtcNow) installTime = utc;
                        }
                        records.Add(new("usb-file-activity", "collected", "usb-storage-install")
                        {
                            ObservedAt = installTime,
                            Provenance = "windows-setupapi-log"
                        });
                        continue;
                    }

                    if (trimmed.Contains('[', StringComparison.Ordinal))
                        pendingUsbInstall = false;
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { limited = true; }

        // e) MountPoints2 registry — only proven USB/removable drive letters and volume GUIDs
        try
        {
            using var mp2 = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2");
            if (mp2 is not null && records.Count < limit)
            {
                foreach (var subkey in ArtifactNames(mp2, false, token, () => limited = true))
                {
                    token.ThrowIfCancellationRequested();
                    if (records.Count >= limit) { limited = true; break; }
                    if (subkey.StartsWith('#')) continue;
                    var isDrive = subkey.Length == 1 && char.IsAsciiLetter(subkey[0]);
                    var isGuid = subkey.StartsWith('{') && subkey.EndsWith('}') && Guid.TryParse(subkey, out _);
                    if (!isDrive && !isGuid) continue;

                    string? locationClass = null;
                    if (isDrive)
                    {
                        var letter = char.ToUpperInvariant(subkey[0]).ToString();
                        if (fixedDrives.Contains(letter) || (!removableDrives.Contains(letter) && !usbMappedDrives.Contains(letter)))
                            continue;
                        locationClass = $"drive-{letter}";
                    }
                    else if (fixedVolumeGuids.Contains(subkey) || !usbVolumeGuids.Contains(subkey))
                    {
                        continue;
                    }

                    try
                    {
                        using var sub = mp2.OpenSubKey(subkey);
                        if (sub is null) continue;
                        var rawLabel = (sub.GetValue("_LabelFromReg") as string) ?? (sub.GetValue("_LabelFromDesktopIni") as string);
                        var safeLabel = rawLabel is not null ? SafeName(rawLabel.Trim()) : null;
                        var lastWrite = TryGetRegistryLastWriteTime(sub);
                        var summary = isDrive
                            ? $"MountPoints2 Sürücü {char.ToUpperInvariant(subkey[0])}:"
                            : $"MountPoints2 Birim {subkey}";
                        if (safeLabel is not null) summary += $" ({safeLabel})";
                        records.Add(new("usb-file-activity", "collected", "usb-mount-point")
                        {
                            Name = safeLabel,
                            LocationClass = locationClass,
                            ObservedAt = lastWrite,
                            FullPath = summary.Length <= 512 && !summary.Any(char.IsControl) ? summary : null,
                            Provenance = "windows-mountpoints2-registry"
                        });
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { limited = true; }
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { limited = true; }

        return Task.FromResult(records.Count == 0
            ? new Collection("absent", records)
            : new Collection(limited ? "limited" : "collected", records,
                limited ? (records.Count >= limit ? "record_limit" : "query_limit") : null));
    }

    private static bool TryExtractBracedGuid(string raw, out string guid)
    {
        guid = "";
        var bStart = raw.IndexOf('{');
        var bEnd = raw.IndexOf('}');
        if (bStart >= 0 && bEnd > bStart)
        {
            var inner = raw[bStart..(bEnd + 1)];
            if (Guid.TryParse(inner, out _))
            {
                guid = inner;
                return true;
            }
        }
        return false;
    }

    private static void ScanShellbags(RegistryKey key, HashSet<string> fixedDrives, HashSet<string> removableDrives,
        HashSet<string> usbMappedDrives, HashSet<string> seenDrives,
        List<Evidence> records, ref bool limited, int limit, CancellationToken token, int depth)
    {
        if (depth > 3) return;
        if (records.Count >= limit) { limited = true; return; }
        try
        {
            var mruList = key.GetValue("MRUListEx") as byte[];
            if (mruList is null) return;
            for (var i = 0; i + 3 < mruList.Length; i += 4)
            {
                token.ThrowIfCancellationRequested();
                if (records.Count >= limit) { limited = true; return; }
                var idx = BinaryPrimitivesReadUInt32(mruList, i);
                if (idx == 0xFFFFFFFF) break;
                var val = key.GetValue(idx.ToString()) as byte[];
                if (val is not null && val.Length >= 5 && (val[2] & 0x70) == 0x20)
                {
                    var drive = FindDriveLetter(val);
                    if (drive is not null && !fixedDrives.Contains(drive) &&
                        (removableDrives.Contains(drive) || usbMappedDrives.Contains(drive)) &&
                        seenDrives.Add(drive))
                    {
                        records.Add(new("usb-file-activity", "collected", "usb-shellbag-navigation")
                        {
                            LocationClass = $"drive-{drive}",
                            Provenance = "windows-shellbag-registry"
                        });
                    }
                }
                try
                {
                    using var sub = key.OpenSubKey(idx.ToString());
                    if (sub is not null)
                        ScanShellbags(sub, fixedDrives, removableDrives, usbMappedDrives, seenDrives, records, ref limited, limit, token, depth + 1);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { limited = true; }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { limited = true; }
    }

    internal static string? ExtractLnkTargetPath(ReadOnlySpan<byte> data) =>
        ExtractLnkTargetInfo(data).TargetPath;

    internal static (string? TargetPath, uint? VolumeDriveType) ExtractLnkTargetInfo(ReadOnlySpan<byte> data) =>
        LnkTargetParser.Parse(data);

    private static string? FindDriveLetter(ReadOnlySpan<byte> data)
    {
        for (var i = 0; i < data.Length - 2; i++)
        {
            if (data[i] is >= (byte)'C' and <= (byte)'Z' &&
                data[i + 1] == (byte)':' &&
                data[i + 2] == (byte)'\\' &&
                (i == 0 || !char.IsAsciiLetterOrDigit((char)data[i - 1])))
                return ((char)data[i]).ToString();
            if (i + 5 < data.Length &&
                data[i] is >= (byte)'C' and <= (byte)'Z' && data[i + 1] == 0 &&
                data[i + 2] == (byte)':' && data[i + 3] == 0 &&
                data[i + 4] == (byte)'\\' && data[i + 5] == 0)
                return ((char)data[i]).ToString();
        }
        return null;
    }

    private static uint BinaryPrimitivesReadUInt32(byte[] data, int offset)
    {
        if (offset + 3 >= data.Length) return 0xFFFFFFFF;
        return BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset));
    }
}
