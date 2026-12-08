using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Fosheptic.Scanner.SystemTools;

/// <summary>
/// Minimizes Fosheptic's own CPU, GPU, and RAM footprint across idle, post-scan, and System Tray states.
/// Uses Windows EcoQoS (Efficiency Mode) and working-set trimming safely on demand.
/// </summary>
internal static partial class AppFootprintOptimizer
{
    private const int ProcessPowerThrottling = 4;
    private const uint ProcessPowerThrottlingCurrentVersion = 1;
    private const uint ProcessPowerThrottlingExecutionSpeed = 0x1;

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessPowerThrottlingState
    {
        public uint Version;
        public uint ControlMask;
        public uint StateMask;
    }

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetProcessInformation(
        IntPtr hProcess,
        int processInformationClass,
        ref ProcessPowerThrottlingState processInformation,
        int processInformationSize);

    [DllImport("psapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EmptyWorkingSet(IntPtr hProcess);

    internal static void SetEcoQosMode(bool enabled)
    {
        try
        {
            using var proc = Process.GetCurrentProcess();
            proc.PriorityClass = enabled ? ProcessPriorityClass.BelowNormal : ProcessPriorityClass.Normal;
        }
        catch (Exception) { }

        try
        {
            var state = new ProcessPowerThrottlingState
            {
                Version = ProcessPowerThrottlingCurrentVersion,
                ControlMask = ProcessPowerThrottlingExecutionSpeed,
                StateMask = enabled ? ProcessPowerThrottlingExecutionSpeed : 0
            };
            _ = SetProcessInformation(
                GetCurrentProcess(),
                ProcessPowerThrottling,
                ref state,
                Marshal.SizeOf<ProcessPowerThrottlingState>());
        }
        catch (Exception) { }
    }

    internal static void TrimSelfMemory(bool fullGc = true)
    {
        try
        {
            if (fullGc)
            {
                GC.Collect(2, GCCollectionMode.Aggressive, blocking: false, compacting: true);
                GC.WaitForPendingFinalizers();
            }
            else
            {
                GC.Collect(1, GCCollectionMode.Optimized, blocking: false);
            }
        }
        catch (Exception) { }

        try
        {
            _ = EmptyWorkingSet(GetCurrentProcess());
        }
        catch (Exception) { }
    }

    internal static void TrimWorkingSet(bool fullGc = false) => TrimSelfMemory(fullGc);

    internal static void EnterTrayLowFootprintMode()
    {
        SetEcoQosMode(true);
        TrimSelfMemory(fullGc: true);
    }

    internal static void ExitTrayLowFootprintMode()
    {
        SetEcoQosMode(false);
    }
}
