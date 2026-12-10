using Fosheptic.Scanner.SystemTools;

namespace Fosheptic.Tests;

public sealed class SingleInstanceTests
{
    [Fact]
    public async Task SingleInstanceGuard_detects_primary_secondary_signals_activation_and_releases_on_dispose()
    {
        if (!OperatingSystem.IsWindows()) return;

        var suffix = Guid.NewGuid().ToString("N");
        var mutexName = $@"Local\Fosheptic_TestMutex_{suffix}";
        var eventName = $@"Local\Fosheptic_TestEvent_{suffix}";

        var activated = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var activationCount = 0;

        var primary = new SingleInstanceGuard(mutexName, eventName);
        try
        {
            Assert.True(primary.IsPrimaryInstance);
            primary.StartListeningForActivation(() =>
            {
                Interlocked.Increment(ref activationCount);
                activated.TrySetResult(true);
            });

            // Secondary detection on same thread and on background thread
            using (var sameThreadSecondary = new SingleInstanceGuard(mutexName, eventName))
            {
                Assert.False(sameThreadSecondary.IsPrimaryInstance);
            }

            var signaled = await Task.Run(() =>
            {
                using var secondary = new SingleInstanceGuard(mutexName, eventName);
                Assert.False(secondary.IsPrimaryInstance);
                return secondary.TrySignalPrimaryInstance();
            }, TestContext.Current.CancellationToken);

            Assert.True(signaled);

            var completed = await Task.WhenAny(activated.Task, Task.Delay(3000, TestContext.Current.CancellationToken));
            Assert.Same(activated.Task, completed);
            Assert.True(await activated.Task);
            Assert.Equal(1, Volatile.Read(ref activationCount));
        }
        finally
        {
            primary.Dispose();
        }

        // After primary is disposed, a new instance can acquire primary ownership cleanly
        using var nextPrimary = new SingleInstanceGuard(mutexName, eventName);
        Assert.True(nextPrimary.IsPrimaryInstance);
    }

    [Fact]
    public void TrySignalPrimaryInstance_returns_false_when_no_primary_exists()
    {
        if (!OperatingSystem.IsWindows()) return;

        var suffix = Guid.NewGuid().ToString("N");
        var mutexName = $@"Local\Fosheptic_MissingMutex_{suffix}";
        var eventName = $@"Local\Fosheptic_MissingEvent_{suffix}";

        using var guard = new SingleInstanceGuard(mutexName, eventName);
        Assert.True(guard.IsPrimaryInstance);

        using var other = new SingleInstanceGuard(mutexName, $@"Local\Fosheptic_NonExistent_{suffix}");
        Assert.False(other.TrySignalPrimaryInstance());
    }
}
