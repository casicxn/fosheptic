namespace Fosheptic.Scanner.SystemTools;

internal sealed class SingleInstanceGuard : IDisposable
{
    internal const string DefaultMutexName = @"Local\Fosheptic_SingleInstance_v1";
    internal const string DefaultActivationEventName = @"Local\Fosheptic_Activate_v1";

    private readonly object _sync = new();
    private readonly string _activationEventName;
    private readonly Mutex _mutex;
    private readonly ManualResetEventSlim _stopEvent = new(false);
    private EventWaitHandle? _activationEvent;
    private Thread? _listenerThread;
    private bool _ownsMutex;
    private bool _disposed;

    internal SingleInstanceGuard(string? mutexName = null, string? activationEventName = null)
    {
        var resolvedMutexName = string.IsNullOrWhiteSpace(mutexName)
            ? DefaultMutexName
            : mutexName.Trim();
        _activationEventName = string.IsNullOrWhiteSpace(activationEventName)
            ? DefaultActivationEventName
            : activationEventName.Trim();

        _mutex = new Mutex(initiallyOwned: true, resolvedMutexName, out var createdNew);
        if (createdNew)
        {
            _ownsMutex = true;
        }
        else
        {
            try
            {
                if (_mutex.WaitOne(0))
                {
                    // Re-entered on the same thread that already owns the live mutex.
                    _mutex.ReleaseMutex();
                }
                _ownsMutex = false;
            }
            catch (AbandonedMutexException)
            {
                // Previous primary instance exited unexpectedly; we now own the mutex.
                _ownsMutex = true;
            }
        }

        if (_ownsMutex && OperatingSystem.IsWindows())
        {
            try
            {
                _activationEvent = new EventWaitHandle(
                    initialState: false,
                    mode: EventResetMode.AutoReset,
                    name: _activationEventName);
            }
            catch
            {
                _activationEvent = null;
            }
        }
    }

    internal bool IsPrimaryInstance => _ownsMutex && !_disposed;

    internal bool TrySignalPrimaryInstance()
    {
        if (!OperatingSystem.IsWindows())
            return false;

        try
        {
            if (EventWaitHandle.TryOpenExisting(_activationEventName, out var existing))
            {
                using (existing)
                {
                    return existing.Set();
                }
            }
        }
        catch
        {
            // Ignore when primary activation handle is unavailable.
        }

        return false;
    }

    internal void StartListeningForActivation(Action onActivate)
    {
        ArgumentNullException.ThrowIfNull(onActivate);

        lock (_sync)
        {
            if (_disposed || !_ownsMutex || _listenerThread is not null)
                return;

            if (_activationEvent is null && OperatingSystem.IsWindows())
            {
                try
                {
                    _activationEvent = new EventWaitHandle(
                        initialState: false,
                        mode: EventResetMode.AutoReset,
                        name: _activationEventName);
                }
                catch
                {
                    return;
                }
            }

            if (_activationEvent is null)
                return;

            var thread = new Thread(() => ListenLoop(onActivate))
            {
                IsBackground = true,
                Name = "Fosheptic-SingleInstanceListener"
            };
            _listenerThread = thread;
            thread.Start();
        }
    }

    private void ListenLoop(Action onActivate)
    {
        var waitHandles = new WaitHandle[] { _stopEvent.WaitHandle, _activationEvent! };

        while (!_disposed)
        {
            int signaled;
            try
            {
                signaled = WaitHandle.WaitAny(waitHandles);
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (AbandonedMutexException)
            {
                break;
            }

            if (signaled == 0 || _disposed)
                break;

            if (signaled == 1)
            {
                try
                {
                    onActivate();
                }
                catch
                {
                    // Never crash background listener from callback exceptions.
                }
            }
        }
    }

    public void Dispose()
    {
        Thread? threadToJoin;
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            _stopEvent.Set();
            threadToJoin = _listenerThread;
            _listenerThread = null;
        }

        if (threadToJoin is not null && threadToJoin.IsAlive && Thread.CurrentThread != threadToJoin)
        {
            try { threadToJoin.Join(500); } catch { }
        }

        try { _activationEvent?.Dispose(); } catch { }
        _activationEvent = null;

        try { _stopEvent.Dispose(); } catch { }

        if (_ownsMutex)
        {
            _ownsMutex = false;
            try { _mutex.ReleaseMutex(); } catch { }
        }

        try { _mutex.Dispose(); } catch { }
    }
}
