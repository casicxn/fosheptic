using System.Globalization;
using System.Management;

namespace Fosheptic.Scanner.SystemTools;

internal sealed record ThermalReading(double? TempC, string Note);

internal sealed record CpuAndGpuThermalSnapshot(ThermalReading Cpu, ThermalReading Gpu);

internal static class CpuTemperatureSensor
{
    private static readonly string[] PreferredCpuSensorNames =
    [
        "CPU Package",
        "Package",
        "Core (Tctl/Tdie)",
        "Tctl/Tdie",
        "CPU Die (average)",
        "Core Average",
        "Core Max",
        "CPU Core",
        "CCD1 (Tdie)"
    ];

    internal static CpuAndGpuThermalSnapshot ReadCpuAndGpu()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new(
                new(null, "Windows thermal counters unavailable"),
                new(null, "Windows GPU telemetry unavailable"));
        }

        var cpu = ReadCpuFallbackTiers();
        var gpu = ReadGpuTemperatureFallback();
        return new(cpu, gpu);
    }

    internal static ThermalReading ReadCpuTemperature()
    {
        if (!OperatingSystem.IsWindows())
            return new(null, "Windows thermal counters unavailable");

        return ReadCpuFallbackTiers();
    }

    internal static ThermalReading ReadGpuTemperatureFallback()
    {
        if (!OperatingSystem.IsWindows())
            return new(null, "Windows GPU telemetry unavailable");

        var wmiGpu = TryReadExternalMonitorWmi(isCpu: false);
        if (wmiGpu.TempC is not null)
            return wmiGpu;

        return new(null, "GPU temperature sensor not exposed");
    }

    internal static double? SelectBestCpuTemperature(IEnumerable<(string Name, float? Value)> sensors)
    {
        var valid = sensors
            .Select(s => (s.Name, Temp: SystemHealthMonitor.ClampTemperatureCelsius(s.Value)))
            .Where(s => s.Temp is not null)
            .ToList();

        if (valid.Count == 0)
            return null;

        foreach (var preferred in PreferredCpuSensorNames)
        {
            var match = valid.FirstOrDefault(s =>
                string.Equals(s.Name, preferred, StringComparison.OrdinalIgnoreCase) ||
                s.Name.Contains(preferred, StringComparison.OrdinalIgnoreCase));
            if (match.Temp is not null)
                return match.Temp;
        }

        return valid.Max(s => s.Temp!.Value);
    }

    internal static void DisposeMonitor()
    {
        // Zero-driver read-only WMI thermal probes do not hold kernel driver handles.
    }

    private static double? SelectBestGpuTemperature(List<(string Name, float? Value)> sensors)
    {
        var valid = sensors
            .Select(s => (s.Name, Temp: SystemHealthMonitor.ClampTemperatureCelsius(s.Value)))
            .Where(s => s.Temp is not null)
            .ToList();

        if (valid.Count == 0)
            return null;

        var core = valid.FirstOrDefault(s =>
            s.Name.Equals("GPU Core", StringComparison.OrdinalIgnoreCase) ||
            s.Name.Contains("Core", StringComparison.OrdinalIgnoreCase));

        return core.Temp ?? valid.Max(s => s.Temp!.Value);
    }

    private static ThermalReading ReadCpuFallbackTiers()
    {
        // Tier 2 (Fallback 1): root\WMI MSAcpi_ThermalZoneTemperature
        var acpiWmi = TryReadMsAcpiThermalZoneWmi();
        if (acpiWmi is not null)
            return new(acpiWmi, "Windows ACPI WMI (MSAcpi_ThermalZoneTemperature)");

        // Tier 3 (Fallback 2): root\CIMV2 Win32_PerfFormattedData_Counters_ThermalZoneInformation
        var perfWmi = TryReadPerfFormattedThermalZoneWmi();
        if (perfWmi is not null)
            return new(perfWmi, "Windows Thermal Zone Performance Counter");

        // Tier 4 (Fallback 3): root\LibreHardwareMonitor / root\OpenHardwareMonitor WMI
        var extWmi = TryReadExternalMonitorWmi(isCpu: true);
        if (extWmi.TempC is not null)
            return extWmi;

        return new(null, "Not exposed by hardware/ACPI sensor (run as Administrator for MSR/SMU readout)");
    }

    private static double? TryReadMsAcpiThermalZoneWmi()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                @"root\WMI",
                "SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature");
            searcher.Options.Timeout = TimeSpan.FromSeconds(2);

            double? maxTemp = null;
            foreach (ManagementBaseObject obj in searcher.Get())
            {
                using (obj)
                {
                    var raw = obj["CurrentTemperature"];
                    if (raw is null) continue;
                    var parsed = SystemHealthMonitor.ParseAcpiKelvinTenths(Convert.ToDouble(raw, CultureInfo.InvariantCulture));
                    if (parsed is not null && (maxTemp is null || parsed.Value > maxTemp.Value))
                        maxTemp = parsed;
                }
            }
            return maxTemp;
        }
        catch
        {
            return null;
        }
    }

    private static double? TryReadPerfFormattedThermalZoneWmi()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                @"root\CIMV2",
                "SELECT HighPrecisionTemperature, Temperature FROM Win32_PerfFormattedData_Counters_ThermalZoneInformation");
            searcher.Options.Timeout = TimeSpan.FromSeconds(2);

            double? maxTemp = null;
            foreach (ManagementBaseObject obj in searcher.Get())
            {
                using (obj)
                {
                    double? parsed = null;
                    var hpRaw = obj["HighPrecisionTemperature"];
                    if (hpRaw is not null)
                        parsed = SystemHealthMonitor.ParseAcpiKelvinTenths(Convert.ToDouble(hpRaw, CultureInfo.InvariantCulture));

                    if (parsed is null)
                    {
                        var tempRaw = obj["Temperature"];
                        if (tempRaw is not null)
                            parsed = SystemHealthMonitor.ParseThermalZoneKelvin(Convert.ToDouble(tempRaw, CultureInfo.InvariantCulture));
                    }

                    if (parsed is not null && (maxTemp is null || parsed.Value > maxTemp.Value))
                        maxTemp = parsed;
                }
            }
            return maxTemp;
        }
        catch
        {
            return null;
        }
    }

    private static ThermalReading TryReadExternalMonitorWmi(bool isCpu)
    {
        string[] namespaces = [@"root\LibreHardwareMonitor", @"root\OpenHardwareMonitor"];
        foreach (var ns in namespaces)
        {
            try
            {
                using var searcher = new ManagementObjectSearcher(
                    ns,
                    "SELECT Name, Identifier, Value FROM Sensor WHERE SensorType='Temperature'");
                searcher.Options.Timeout = TimeSpan.FromSeconds(2);

                var candidates = new List<(string Name, float? Value)>();
                foreach (ManagementBaseObject obj in searcher.Get())
                {
                    using (obj)
                    {
                        var id = obj["Identifier"]?.ToString() ?? string.Empty;
                        var name = obj["Name"]?.ToString() ?? string.Empty;
                        var valObj = obj["Value"];
                        if (valObj is null) continue;

                        var isCpuSensor = id.Contains("cpu", StringComparison.OrdinalIgnoreCase) ||
                                          name.Contains("CPU", StringComparison.OrdinalIgnoreCase) ||
                                          name.Contains("Core", StringComparison.OrdinalIgnoreCase) ||
                                          name.Contains("Tctl", StringComparison.OrdinalIgnoreCase);

                        var isGpuSensor = id.Contains("gpu", StringComparison.OrdinalIgnoreCase) ||
                                          name.Contains("GPU", StringComparison.OrdinalIgnoreCase);

                        if ((isCpu && isCpuSensor) || (!isCpu && isGpuSensor))
                        {
                            var val = Convert.ToSingle(valObj, CultureInfo.InvariantCulture);
                            candidates.Add((name, val));
                        }
                    }
                }

                var selected = isCpu
                    ? SelectBestCpuTemperature(candidates)
                    : SelectBestGpuTemperature(candidates);

                if (selected is not null)
                {
                    var label = ns.EndsWith("LibreHardwareMonitor", StringComparison.Ordinal)
                        ? "LibreHardwareMonitor WMI"
                        : "OpenHardwareMonitor WMI";
                    return new(selected, label);
                }
            }
            catch
            {
                // Namespace not present; try next fallback.
            }
        }

        return new(null, "External monitor WMI unavailable");
    }
}
