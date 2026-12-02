using System.Buffers.Binary;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Fosheptic.Wire;

namespace Fosheptic.Scanner;

internal sealed partial class QuickScan
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security,
        uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle handle, uint code, byte[]? input, int inputSize,
        [Out] byte[] output, int outputSize, out int returned, IntPtr overlapped);

    private static void UsnDiagnostic(string stage, int code) { }
    private static readonly HashSet<string> UsnPriorityExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".asi", ".lua", ".pf", ".lnk", ".zip", ".rar", ".7z",
        ".bat", ".ps1", ".cmd", ".vbs", ".sys", ".dmp", ".cfg", ".json", ".log",
        ".rpf", ".meta", ".ymt", ".reg", ".ini"
    };

    private static Task<Collection> UsnEvidence(CancellationToken token)
    {
        const uint queryJournal = 0x000900f4, readJournal = 0x000900bb;
        const int usnLimit = 80;
        const int maxChunksPerDrive = 160;
        var threatRecords = new Queue<Evidence>(usnLimit);
        var priorityRecords = new Queue<Evidence>(usnLimit);
        var genericRecords = new Queue<Evidence>(usnLimit);
        var totalObserved = 0;
        var successful = false;
        var failed = false;
        var unsupported = false;
        var drives = DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed).Take(5).ToArray();
        if (drives.Length > 4) failed = true;
        foreach (var drive in drives.Take(4))
        {
            token.ThrowIfCancellationRequested();
            try
            {
                if (!drive.IsReady || !drive.DriveFormat.Equals("NTFS", StringComparison.OrdinalIgnoreCase)) continue;
                var root = drive.Name;
                if (root.Length != 3 || !char.IsAsciiLetter(root[0]) || root[1] != ':') continue;
                using var volume = CreateFile(@"\\.\" + root[..2], 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
                if (volume.IsInvalid) { UsnDiagnostic("open",Marshal.GetLastWin32Error()); failed = true; continue; }
                var journal = new byte[80];
                if (!DeviceIoControl(volume, queryJournal, null, 0, journal, journal.Length, out var infoLength, IntPtr.Zero) || infoLength < 56)
                {
                    var priorError=Marshal.GetLastWin32Error();
                    if(!DeviceIoControl(volume,queryJournal,null,0,journal,56,out infoLength,IntPtr.Zero)||infoLength<56)
                    {UsnDiagnostic("query",Marshal.GetLastWin32Error()==0?priorError:Marshal.GetLastWin32Error());failed=true;continue;}
                }
                var journalId = BinaryPrimitives.ReadUInt64LittleEndian(journal);
                var first = BinaryPrimitives.ReadInt64LittleEndian(journal.AsSpan(8));
                var next = BinaryPrimitives.ReadInt64LittleEndian(journal.AsSpan(16));
                if (first < 0 || next < first) { failed = true; continue; }
                var input = new byte[48];
                BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(8), uint.MaxValue);
                BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(32), journalId);
                BinaryPrimitives.WriteUInt16LittleEndian(input.AsSpan(40),2);
                BinaryPrimitives.WriteUInt16LittleEndian(input.AsSpan(42),2);
                var output = new byte[65536];
                var currentStart = Math.Max(first, next - Math.Min(next, 8L * 1024 * 1024));
                var inputSize = input.Length;
                if (!TryReadUsn(volume, readJournal, input, currentStart, ref inputSize, output, out var count))
                {
                    var error = Marshal.GetLastWin32Error();
                    // Fallback to bounded tail or queried valid boundary; never create or reset the journal.
                    currentStart = Math.Max(first, next - Math.Min(next, 2L * 1024 * 1024));
                    inputSize = input.Length;
                    if (!TryReadUsn(volume, readJournal, input, currentStart, ref inputSize, output, out count))
                    {
                        currentStart = first;
                        inputSize = input.Length;
                        if (!TryReadUsn(volume, readJournal, input, currentStart, ref inputSize, output, out count))
                        {
                            UsnDiagnostic("read", Marshal.GetLastWin32Error() == 0 ? error : Marshal.GetLastWin32Error());
                            failed = true;
                            continue;
                        }
                    }
                }
                successful = true;
                for (var chunk = 0; chunk < maxChunksPerDrive; chunk++)
                {
                    if (chunk > 0)
                    {
                        var nextChunkUsn = BinaryPrimitives.ReadInt64LittleEndian(output.AsSpan(0, 8));
                        if (count <= 8 || nextChunkUsn <= currentStart || nextChunkUsn >= next) break;
                        currentStart = nextChunkUsn;
                        BinaryPrimitives.WriteInt64LittleEndian(input, currentStart);
                        if (!DeviceIoControl(volume, readJournal, input, inputSize, output, output.Length, out count, IntPtr.Zero) || count < 8)
                            break;
                    }
                    var pos = 8;
                    while (pos < count)
                    {
                        token.ThrowIfCancellationRequested();
                        if (count - pos < 8) { unsupported = true; break; }
                        var length = BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(pos));
                        if (length < 8 || length > count - pos) { unsupported = true; break; }
                        var record = ArtifactParsing.UsnRecordDetailed(output.AsSpan(pos, (int)length));
                        if (record is { } item)
                        {
                            var safeName = SafeName(item.Name);
                            if (safeName is not null)
                            {
                                totalObserved++;
                                var ev = new Evidence("windows-usn", "collected", item.Change)
                                {
                                    Name = safeName,
                                    ObservedAt = item.Time,
                                    Code = item.ReasonHex,
                                    RelatedName = item.DetailTokens,
                                    FullPath = FormatUsnDescription(item.ReasonHex, item.DetailTokens),
                                    Provenance = "windows-usn-journal"
                                };
                                var ext = Path.GetExtension(safeName);
                                var isBinaryExt = ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
                                                  ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
                                                  ext.Equals(".asi", StringComparison.OrdinalIgnoreCase) ||
                                                  ext.Equals(".pf", StringComparison.OrdinalIgnoreCase) ||
                                                  ext.Equals(".sys", StringComparison.OrdinalIgnoreCase) ||
                                                  ext.Equals(".lua", StringComparison.OrdinalIgnoreCase) ||
                                                  ext.Equals(".rpf", StringComparison.OrdinalIgnoreCase) ||
                                                  ext.Equals(".meta", StringComparison.OrdinalIgnoreCase) ||
                                                  ext.Equals(".node", StringComparison.OrdinalIgnoreCase);
                                var isDllOrExecModified = item.Change == "file-modified" ||
                                    item.DetailTokens.Contains("overwritten", StringComparison.OrdinalIgnoreCase) ||
                                    item.DetailTokens.Contains("extended", StringComparison.OrdinalIgnoreCase) ||
                                    item.DetailTokens.Contains("truncated", StringComparison.OrdinalIgnoreCase) ||
                                    item.DetailTokens.Contains("acl-changed", StringComparison.OrdinalIgnoreCase) ||
                                    item.DetailTokens.Contains("ads-stream", StringComparison.OrdinalIgnoreCase);
                                var isHighThreat = FileHeuristics.IsKnownThreatName(safeName) ||
                                    (((item.Change is "file-deleted" or "file-renamed") ||
                                      item.DetailTokens.Contains("timestomp", StringComparison.OrdinalIgnoreCase) ||
                                      (isDllOrExecModified && (ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
                                                               ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
                                                               ext.Equals(".asi", StringComparison.OrdinalIgnoreCase) ||
                                                               ext.Equals(".sys", StringComparison.OrdinalIgnoreCase) ||
                                                               ext.Equals(".node", StringComparison.OrdinalIgnoreCase)))) &&
                                     isBinaryExt);
                                if (isHighThreat)
                                    EnqueueBounded(threatRecords, ev, usnLimit);
                                else if (UsnPriorityExtensions.Contains(ext))
                                    EnqueueBounded(priorityRecords, ev, usnLimit);
                                else
                                    EnqueueBounded(genericRecords, ev, usnLimit);
                            }
                        }
                        else unsupported = true;
                        pos += (int)length;
                    }
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or Win32Exception) { failed = true; }
        }
        var records = new List<Evidence>(usnLimit);
        foreach (var item in threatRecords.Reverse().Take(usnLimit))
            records.Add(item);
        if (records.Count < usnLimit)
        {
            var rem = usnLimit - records.Count;
            foreach (var item in priorityRecords.Reverse().Take(rem))
                records.Add(item);
        }
        if (records.Count < usnLimit)
        {
            var remaining = usnLimit - records.Count;
            foreach (var item in genericRecords.Reverse().Take(remaining))
                records.Add(item);
        }
        return Task.FromResult(!successful
            ? new Collection("unavailable", records, failed ? "source_error" : "source_missing")
            : new Collection("limited", records, totalObserved > usnLimit ? "record_limit" : failed ? "source_error" : unsupported ? "unsupported_format" : "scope_limited"));
    }

    private static bool TryReadUsn(SafeFileHandle volume, uint readJournal, byte[] input, long startUsn,
        ref int inputSize, byte[] output, out int count)
    {
        BinaryPrimitives.WriteInt64LittleEndian(input, startUsn);
        if (DeviceIoControl(volume, readJournal, input, input.Length, output, output.Length, out count, IntPtr.Zero) && count >= 8)
        {
            inputSize = input.Length;
            return true;
        }
        if (DeviceIoControl(volume, readJournal, input, 40, output, output.Length, out count, IntPtr.Zero) && count >= 8)
        {
            inputSize = 40;
            return true;
        }
        return false;
    }

    private static void EnqueueBounded(Queue<Evidence> queue, Evidence item, int max)
    {
        if (queue.Count == max) queue.Dequeue();
        queue.Enqueue(item);
    }

    private static string FormatUsnDescription(string reasonHex, string detailTokens)
    {
        var reason = uint.TryParse(reasonHex, System.Globalization.NumberStyles.HexNumber,
            System.Globalization.CultureInfo.InvariantCulture, out var r) ? r : 0u;
        var actions = new List<string>();
        if ((reason & 0x200) != 0) actions.Add("Dosya silindi");
        if ((reason & 0x100) != 0) actions.Add("Dosya oluşturuldu");
        if ((reason & 0x1) != 0) actions.Add("veri üzerine yazıldı");
        if ((reason & 0x2) != 0) actions.Add("veri genişletildi");
        if ((reason & 0x4) != 0) actions.Add("veri kırpıldı");
        if ((reason & 0x1000) != 0) actions.Add("eski ad değiştirildi");
        if ((reason & 0x2000) != 0) actions.Add("yeni ad verildi");
        if ((reason & 0x8000) != 0) actions.Add("temel bilgi/zaman değiştirildi");
        if ((reason & 0x800) != 0) actions.Add("güvenlik/ACL değiştirildi");
        if ((reason & 0x30) != 0) actions.Add("ADS akışı değiştirildi");
        if (actions.Count == 0) actions.Add((reason & 0x80000000) != 0 ? "Dosya kapatıldı" : "Dosya kaydı güncellendi");
        var summary = string.Join(" + ", actions);
        if (char.IsLower(summary[0])) summary = char.ToUpper(summary[0]) + summary[1..];
        var hasHidden = detailTokens.Contains("hidden", StringComparison.Ordinal);
        var hasSystem = detailTokens.Contains("system", StringComparison.Ordinal);
        var attrSuffix = (hasHidden, hasSystem) switch
        {
            (true, true) => " (Gizli + Sistem özniteliği)",
            (true, false) => " (Gizli öznitelik)",
            (false, true) => " (Sistem özniteliği)",
            _ => ""
        };
        var full = $"USN [0x{reasonHex}]: {summary}{attrSuffix}";
        return full.Length <= 512 ? full : full[..512];
    }
}
