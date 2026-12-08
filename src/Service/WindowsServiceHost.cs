using System.Runtime.InteropServices;
using WebGuard.Core;

namespace WebGuard.Service;

/// <summary>
/// Native Win32 Windows Service host using advapi32.dll Service Control Dispatcher.
/// </summary>
public static class WindowsServiceHost
{
    public const uint SERVICE_CONTROL_STOP = 1;
    public const uint SERVICE_CONTROL_INTERROGATE = 4;
    public const uint SERVICE_CONTROL_SHUTDOWN = 5;
    public const uint SERVICE_CONTROL_RELOAD = 128;

    private const uint SERVICE_WIN32_OWN_PROCESS = 0x00000010;
    private const uint SERVICE_STOPPED = 0x00000001;
    private const uint SERVICE_START_PENDING = 0x00000002;
    private const uint SERVICE_STOP_PENDING = 0x00000003;
    private const uint SERVICE_RUNNING = 0x00000004;

    private const uint SERVICE_ACCEPT_STOP = 0x00000001;
    private const uint SERVICE_ACCEPT_SHUTDOWN = 0x00000004;

    private const uint NO_ERROR = 0;

    private delegate void ServiceMainDelegate(uint argc, IntPtr argv);
    private delegate uint ServiceCtrlHandlerExDelegate(uint control, uint eventType, IntPtr eventData, IntPtr context);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SERVICE_TABLE_ENTRYW
    {
        public string? lpServiceName;
        public IntPtr lpServiceProc;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceCtrlDispatcherW(SERVICE_TABLE_ENTRYW[] lpServiceStartTable);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerExW(
        string lpServiceName,
        ServiceCtrlHandlerExDelegate lpHandlerProc,
        IntPtr lpContext);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceStatus(IntPtr hServiceStatus, ref SERVICE_STATUS lpServiceStatus);

    private static IntPtr _statusHandle = IntPtr.Zero;
    private static SERVICE_STATUS _status;
    private static WebGuardEngine? _engine;
    private static ManualResetEventSlim? _stopEvent;

    // Keep delegates rooted to prevent GC collection while native SCM calls back
    private static ServiceMainDelegate? _serviceMainDel;
    private static ServiceCtrlHandlerExDelegate? _ctrlHandlerDel;

    public static int Run()
    {
        _serviceMainDel = ServiceMain;
        _ctrlHandlerDel = ControlHandler;

        var table = new SERVICE_TABLE_ENTRYW[]
        {
            new()
            {
                lpServiceName = WebGuardPaths.ServiceName,
                lpServiceProc = Marshal.GetFunctionPointerForDelegate(_serviceMainDel)
            },
            new()
            {
                lpServiceName = null,
                lpServiceProc = IntPtr.Zero
            }
        };

        if (!StartServiceCtrlDispatcherW(table))
        {
            return Marshal.GetLastWin32Error();
        }

        return 0;
    }

    private static void ServiceMain(uint argc, IntPtr argv)
    {
        _stopEvent = new ManualResetEventSlim(false);
        _statusHandle = RegisterServiceCtrlHandlerExW(WebGuardPaths.ServiceName, _ctrlHandlerDel!, IntPtr.Zero);
        if (_statusHandle == IntPtr.Zero)
        {
            return;
        }

        _status = new SERVICE_STATUS
        {
            dwServiceType = SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState = SERVICE_START_PENDING,
            dwControlsAccepted = 0,
            dwWin32ExitCode = NO_ERROR,
            dwWaitHint = 10000
        };
        SetServiceStatus(_statusHandle, ref _status);

        try
        {
            _engine = new WebGuardEngine();
            _engine.Start();

            _status.dwCurrentState = SERVICE_RUNNING;
            _status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
            _status.dwWaitHint = 0;
            SetServiceStatus(_statusHandle, ref _status);

            _stopEvent.Wait();
        }
        catch (Exception ex)
        {
            new BlockLogger().LogError($"ServiceMain fatal exception: {ex}");
            _status.dwWin32ExitCode = 1;
        }
        finally
        {
            _status.dwCurrentState = SERVICE_STOP_PENDING;
            _status.dwControlsAccepted = 0;
            _status.dwWaitHint = 5000;
            SetServiceStatus(_statusHandle, ref _status);

            if (_engine != null)
            {
                try
                {
                    _engine.StopAsync().GetAwaiter().GetResult();
                }
                catch
                {
                    // Ignore stop cleanup exceptions
                }
                _engine.Dispose();
                _engine = null;
            }

            _status.dwCurrentState = SERVICE_STOPPED;
            _status.dwWaitHint = 0;
            SetServiceStatus(_statusHandle, ref _status);
            _stopEvent.Dispose();
            _stopEvent = null;
        }
    }

    private static uint ControlHandler(uint control, uint eventType, IntPtr eventData, IntPtr context)
    {
        switch (control)
        {
            case SERVICE_CONTROL_STOP:
            case SERVICE_CONTROL_SHUTDOWN:
                _status.dwCurrentState = SERVICE_STOP_PENDING;
                _status.dwControlsAccepted = 0;
                _status.dwWaitHint = 5000;
                SetServiceStatus(_statusHandle, ref _status);
                _stopEvent?.Set();
                return NO_ERROR;

            case SERVICE_CONTROL_RELOAD:
                try
                {
                    _engine?.Reload();
                }
                catch (Exception ex)
                {
                    new BlockLogger().LogError($"Service reload control failed: {ex.Message}");
                }
                return NO_ERROR;

            case SERVICE_CONTROL_INTERROGATE:
                SetServiceStatus(_statusHandle, ref _status);
                return NO_ERROR;

            default:
                return 120; // ERROR_CALL_NOT_IMPLEMENTED
        }
    }
}

