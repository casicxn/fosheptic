using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Tests;

public sealed class GpuFanControlTests
{
    [Fact]
    public void EvaluateFanCurve_interpolates_clamps_and_enforces_88C_emergency_override()
    {
        var curve = new[]
        {
            new FanCurvePoint(70, 70),
            new FanCurvePoint(40, 30), // intentionally unsorted to test normalization
            new FanCurvePoint(85, 95)
        };

        // Below first point -> clamped to first point (and minSpeed)
        Assert.Equal(30, GpuFanControlService.EvaluateFanCurve(25.0, curve, minSpeed: 30, maxSpeed: 100));
        Assert.Equal(35, GpuFanControlService.EvaluateFanCurve(25.0, curve, minSpeed: 35, maxSpeed: 100));

        // Exact knot
        Assert.Equal(30, GpuFanControlService.EvaluateFanCurve(40.0, curve));
        Assert.Equal(70, GpuFanControlService.EvaluateFanCurve(70.0, curve));

        // Linear midpoint between (40, 30) and (70, 70): 55C -> 50%
        Assert.Equal(50, GpuFanControlService.EvaluateFanCurve(55.0, curve));

        // Clamped to maxSpeed below emergency threshold
        Assert.Equal(80, GpuFanControlService.EvaluateFanCurve(85.0, curve, minSpeed: 30, maxSpeed: 80));

        // Emergency override at >= 88C -> 100% (maxSpeed)
        Assert.Equal(100, GpuFanControlService.EvaluateFanCurve(88.0, new[] { new FanCurvePoint(40, 30), new FanCurvePoint(95, 50) }));
        Assert.Equal(100, GpuFanControlService.EvaluateFanCurve(93.5, new[] { new FanCurvePoint(40, 20) }));

        // NaN / empty points safe fallback
        Assert.Equal(50, GpuFanControlService.EvaluateFanCurve(double.NaN, curve));
        Assert.Equal(50, GpuFanControlService.EvaluateFanCurve(60.0, Array.Empty<FanCurvePoint>()));
    }

    [Fact]
    public void ApplyHysteresis_prevents_oscillation_inside_deadband_and_bypasses_at_emergency_temp()
    {
        // Initial application (NaN / -1) -> applies desired speed immediately
        Assert.Equal(50, GpuFanControlService.ApplyHysteresis(55.0, double.NaN, -1, 50));

        // Inside +-2C deadband (55 -> 56 or 54) -> holds lastAppliedSpeed (50)
        Assert.Equal(50, GpuFanControlService.ApplyHysteresis(56.0, 55.0, 50, 52));
        Assert.Equal(50, GpuFanControlService.ApplyHysteresis(54.0, 55.0, 50, 48));
        Assert.Equal(50, GpuFanControlService.ApplyHysteresis(53.5, 55.0, 50, 46));

        // Meets or exceeds 2C delta -> transitions to desired speed
        Assert.Equal(54, GpuFanControlService.ApplyHysteresis(57.0, 55.0, 50, 54));
        Assert.Equal(46, GpuFanControlService.ApplyHysteresis(53.0, 55.0, 50, 46));

        // Emergency >= 88C ALWAYS bypasses hysteresis even if delta < 2C
        Assert.Equal(100, GpuFanControlService.ApplyHysteresis(88.0, 87.0, 85, 100));
    }

    [Fact]
    public void GetPresetCurve_returns_valid_ascending_curves_for_all_presets()
    {
        foreach (var preset in new[] { "silent", "balanced", "aggressive", "SILENT", "unknown-fallback" })
        {
            var pts = GpuFanControlService.GetPresetCurve(preset);
            Assert.True(pts.Count >= 5);
            for (var i = 1; i < pts.Count; i++)
            {
                Assert.True(pts[i].TempC > pts[i - 1].TempC);
                Assert.True(pts[i].SpeedPercent >= pts[i - 1].SpeedPercent);
            }
            Assert.Equal(100, GpuFanControlService.EvaluateFanCurve(88.0, pts));
        }
    }

    [Fact]
    public void GpuFanControlService_read_telemetry_and_validation_never_throw()
    {
        using var svc = new GpuFanControlService();

        Assert.NotEmpty(svc.CurrentCurve);
        var invalidCurve = svc.ApplyCustomCurve(Array.Empty<FanCurvePoint>());
        Assert.False(invalidCurve.Success);

        var telemetry = svc.ReadTelemetry();
        Assert.NotNull(telemetry);
        Assert.False(string.IsNullOrWhiteSpace(telemetry.StatusNote));
        Assert.True(telemetry.MinSpeedPercent >= 0);
        Assert.True(telemetry.MaxSpeedPercent >= telemetry.MinSpeedPercent);
        Assert.Equal(FanControlMode.Auto, telemetry.ActiveMode);

        if (telemetry.Supported)
        {
            Assert.False(string.IsNullOrWhiteSpace(telemetry.GpuName));
            Assert.True(telemetry.FanCount >= 1);
            if (telemetry.GpuTempC.HasValue)
                Assert.InRange(telemetry.GpuTempC.Value, 10, 120);
            if (telemetry.CurrentSpeedPercent.HasValue)
                Assert.InRange(telemetry.CurrentSpeedPercent.Value, 0, 100);
        }

        // Calling RestoreAuto safely on clean/non-modified service is a safe no-op
        svc.RestoreAuto();
    }

    [Fact]
    public void FanControlProfile_roundtrips_clamps_handles_corrupt_json_and_respects_apply_on_startup()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FoshepticFanProfile-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var profilePath = Path.Combine(tempDir, "fan-control.json");

            // 1. Missing file -> safe defaults
            using (var svc1 = new GpuFanControlService(profilePath))
            {
                Assert.Equal(FanControlMode.Auto, svc1.CurrentProfile.PreferredMode);
                Assert.Equal(50, svc1.CurrentProfile.ManualSpeedPercent);
                Assert.False(svc1.CurrentProfile.ApplyOnStartup);
                Assert.NotEmpty(svc1.CurrentProfile.CurvePoints);

                // Save clamped profile with ApplyOnStartup = false
                var customPoints = new[]
                {
                    new FanCurvePoint(75, 80),
                    new FanCurvePoint(40, 35)
                };
                svc1.SaveProfile(new FanControlProfile(
                    PreferredMode: FanControlMode.CustomCurve,
                    ManualSpeedPercent: 140, // clamped to 100
                    ApplyOnStartup: false,
                    CurvePoints: customPoints));

                Assert.Equal(100, svc1.CurrentProfile.ManualSpeedPercent);
                Assert.Equal(40, svc1.CurrentProfile.CurvePoints[0].TempC);

                // ApplySavedProfileIfEnabled returns false when ApplyOnStartup is false
                var startupDisabled = svc1.ApplySavedProfileIfEnabled();
                Assert.False(startupDisabled.Success);
            }

            // 2. Reload from disk -> matches saved & clamped profile
            using (var svc2 = new GpuFanControlService(profilePath))
            {
                Assert.Equal(FanControlMode.CustomCurve, svc2.CurrentProfile.PreferredMode);
                Assert.Equal(100, svc2.CurrentProfile.ManualSpeedPercent);
                Assert.False(svc2.CurrentProfile.ApplyOnStartup);
                Assert.Equal(2, svc2.CurrentProfile.CurvePoints.Count);
                Assert.Equal(40, svc2.CurrentCurve[0].TempC);
                Assert.Equal(75, svc2.CurrentCurve[1].TempC);
            }

            // 3. Corrupt JSON -> falls back to safe defaults without throwing
            File.WriteAllText(profilePath, "{ invalid json !!!");
            using (var svc3 = new GpuFanControlService(profilePath))
            {
                Assert.Equal(FanControlMode.Auto, svc3.CurrentProfile.PreferredMode);
                Assert.Equal(50, svc3.CurrentProfile.ManualSpeedPercent);
                Assert.False(svc3.CurrentProfile.ApplyOnStartup);
                Assert.True(svc3.CurrentProfile.CurvePoints.Count >= 5);
            }
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }
}
