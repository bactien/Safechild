using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using WebGuard.Core;
using WebGuard.Proxy;
using WebGuard.SystemInfo;

namespace WebGuard.Service;

/// <summary>
/// Manages Windows Service installation, uninstallation, lifecycle control, failure recovery,
/// and hardened service DACL via native advapi32.dll SCM APIs.
/// </summary>
public static class ServiceInstaller
{
    private const uint SC_MANAGER_ALL_ACCESS = 0xF003F;
    private const uint SC_MANAGER_CONNECT = 0x0001;
    private const uint SERVICE_ALL_ACCESS = 0xF01FF;
    private const uint SERVICE_QUERY_STATUS = 0x0004;
    private const uint SERVICE_START = 0x0010;
    private const uint SERVICE_STOP = 0x0020;
    private const uint SERVICE_USER_DEFINED_CONTROL = 0x0100;
    private const uint WRITE_DAC = 0x00040000;

    private const uint SERVICE_WIN32_OWN_PROCESS = 0x00000010;
    private const uint SERVICE_AUTO_START = 0x00000002;
    private const uint SERVICE_ERROR_NORMAL = 0x00000001;
    private const uint SERVICE_NO_CHANGE = 0xFFFFFFFF;

    private const uint SERVICE_CONFIG_DESCRIPTION = 1;
    private const uint SERVICE_CONFIG_FAILURE_ACTIONS = 2;
    private const uint SC_ACTION_RESTART = 1;
    private const uint DACL_SECURITY_INFORMATION = 0x00000004;
    private const uint SDDL_REVISION_1 = 1;

    private const uint SERVICE_STOPPED = 1;
    private const uint SERVICE_RUNNING = 4;
    private const uint SERVICE_CONTROL_STOP = 1;
    private const uint SERVICE_CONTROL_RELOAD = 128;

    private const int ERROR_SERVICE_DOES_NOT_EXIST = 1060;
    private const int ERROR_SERVICE_ALREADY_RUNNING = 1056;
    private const int ERROR_SERVICE_NOT_ACTIVE = 1062;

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

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SERVICE_DESCRIPTIONW
    {
        public string lpDescription;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SC_ACTION
    {
        public uint Type;
        public uint Delay;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SERVICE_FAILURE_ACTIONSW
    {
        public uint dwResetPeriod;
        public string? lpRebootMsg;
        public string? lpCommand;
        public uint cActions;
        public IntPtr lpsaActions;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateServiceW(
        IntPtr hSCManager,
        string lpServiceName,
        string lpDisplayName,
        uint dwDesiredAccess,
        uint dwServiceType,
        uint dwStartType,
        uint dwErrorControl,
        string lpBinaryPathName,
        string? lpLoadOrderGroup,
        IntPtr lpdwTagId,
        string? lpDependencies,
        string? lpServiceStartName,
        string? lpPassword);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceW(IntPtr hService, uint dwNumServiceArgs, IntPtr lpServiceArgVectors);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ControlService(IntPtr hService, uint dwControl, out SERVICE_STATUS lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteService(IntPtr hService);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(IntPtr hService, out SERVICE_STATUS lpServiceStatus);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfigW(
        IntPtr hService,
        uint dwServiceType,
        uint dwStartType,
        uint dwErrorControl,
        string? lpBinaryPathName,
        string? lpLoadOrderGroup,
        IntPtr lpdwTagId,
        string? lpDependencies,
        string? lpServiceStartName,
        string? lpPassword,
        string? lpDisplayName);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfig2W(IntPtr hService, uint dwInfoLevel, IntPtr lpInfo);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceObjectSecurity(IntPtr hService, uint dwSecurityInformation, IntPtr lpSecurityDescriptor);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string StringSecurityDescriptor,
        uint StringRevision,
        out IntPtr SecurityDescriptor,
        out uint SecurityDescriptorSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public static void Install(string? serviceExeSourcePath = null)
    {
        string? currentExe = string.IsNullOrWhiteSpace(serviceExeSourcePath)
            ? Environment.ProcessPath
            : serviceExeSourcePath;
        if (string.IsNullOrEmpty(currentExe) || !File.Exists(currentExe))
        {
            throw new InvalidOperationException($"Cannot locate WebGuard service executable: {currentExe ?? "<null>"}");
        }

        // 1. Harden directories & copy binary to C:\Program Files\WebGuard\WebGuard.exe
        SecurityAcl.HardenInstallDirectory(WebGuardPaths.InstallDir);
        SecurityAcl.HardenDataDirectory(WebGuardPaths.DataDir);
        SecurityAcl.HardenDataDirectory(WebGuardPaths.LogDir);

        string targetExe = WebGuardPaths.InstalledExePath;
        if (!string.Equals(Path.GetFullPath(currentExe), Path.GetFullPath(targetExe), StringComparison.OrdinalIgnoreCase))
        {
            // Stop existing service and wait until OS unmaps its .exe before overwriting
            TryStopIfInstalled();
            WaitForInstalledProcessExit(targetExe);
            CopyFileWithRetry(currentExe, targetExe);
        }

        // Initialize default config if not already present
        WebGuardConfig.LoadOrCreate(hardenAcl: true);

        // 2. Register or update Windows Service running under LocalSystem
        IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_ALL_ACCESS);
        if (scm == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenSCManagerW failed.");
        }

        string binPath = $"\"{targetExe}\" --service";
        IntPtr service = IntPtr.Zero;

        try
        {
            service = OpenServiceW(scm, WebGuardPaths.ServiceName, SERVICE_ALL_ACCESS | WRITE_DAC);
            if (service == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                if (err != ERROR_SERVICE_DOES_NOT_EXIST)
                {
                    throw new Win32Exception(err, "OpenServiceW failed.");
                }

                service = CreateServiceW(
                    scm,
                    WebGuardPaths.ServiceName,
                    WebGuardPaths.ServiceDisplayName,
                    SERVICE_ALL_ACCESS | WRITE_DAC,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    binPath,
                    null,
                    IntPtr.Zero,
                    "BFE\0\0", // Depends on Base Filtering Engine
                    "LocalSystem",
                    null);

                if (service == IntPtr.Zero)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateServiceW failed.");
                }
            }
            else
            {
                if (!ChangeServiceConfigW(
                        service,
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_AUTO_START,
                        SERVICE_ERROR_NORMAL,
                        binPath,
                        null,
                        IntPtr.Zero,
                        "BFE\0\0",
                        "LocalSystem",
                        null,
                        WebGuardPaths.ServiceDisplayName))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "ChangeServiceConfigW failed.");
                }
            }

            SetDescriptionAndRecovery(service);
            HardenServiceDacl(service);
            RegisterTrayAutoRun(targetExe);
            StartServiceAndWait(service);
        }
        finally
        {
            if (service != IntPtr.Zero) CloseServiceHandle(service);
            CloseServiceHandle(scm);
        }
    }

    public static void Uninstall(bool purgeData)
    {
        IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_ALL_ACCESS);
        if (scm == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenSCManagerW failed.");
        }

        try
        {
            IntPtr service = OpenServiceW(scm, WebGuardPaths.ServiceName, SERVICE_ALL_ACCESS);
            if (service != IntPtr.Zero)
            {
                try
                {
                    StopServiceAndWait(service);
                    if (!DeleteService(service))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "DeleteService failed.");
                    }
                }
                finally
                {
                    CloseServiceHandle(service);
                }
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }

        // Restore any backed-up user WinINET proxy keys and unlock any locked drives
        try
        {
            new PerUserProxyManager(new BlockLogger()).RestoreAll();
            new DriveLocker(new BlockLogger()).EmergencyUnlockAll();
            UnregisterTrayAutoRun();
        }
        catch
        {
            // Best effort restore
        }

        if (purgeData && Directory.Exists(WebGuardPaths.DataDir))
        {
            Directory.Delete(WebGuardPaths.DataDir, recursive: true);
        }
    }

    public static void Start()
    {
        WithService(SERVICE_START | SERVICE_QUERY_STATUS, StartServiceAndWait);
    }

    public static void Stop()
    {
        WithService(SERVICE_STOP | SERVICE_QUERY_STATUS, StopServiceAndWait);
    }

    public static void Restart()
    {
        WithService(SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS, service =>
        {
            StopServiceAndWait(service);
            StartServiceAndWait(service);
        });
    }

    public static bool TrySendReload()
    {
        IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            IntPtr service = OpenServiceW(scm, WebGuardPaths.ServiceName, SERVICE_USER_DEFINED_CONTROL | SERVICE_QUERY_STATUS);
            if (service == IntPtr.Zero)
            {
                return false;
            }

            try
            {
                if (!QueryServiceStatus(service, out SERVICE_STATUS st) || st.dwCurrentState != SERVICE_RUNNING)
                {
                    return false;
                }

                return ControlService(service, SERVICE_CONTROL_RELOAD, out _);
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    public static string GetStatusText()
    {
        IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero)
        {
            return "Unknown (SCM open failed)";
        }

        try
        {
            IntPtr service = OpenServiceW(scm, WebGuardPaths.ServiceName, SERVICE_QUERY_STATUS);
            if (service == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                return err == ERROR_SERVICE_DOES_NOT_EXIST ? "Not Installed" : $"Unknown (err {err})";
            }

            try
            {
                if (!QueryServiceStatus(service, out SERVICE_STATUS status))
                {
                    return "Unknown";
                }

                return status.dwCurrentState switch
                {
                    1 => "Stopped",
                    2 => "Start Pending",
                    3 => "Stop Pending",
                    4 => "Running",
                    5 => "Continue Pending",
                    6 => "Pause Pending",
                    7 => "Paused",
                    _ => $"State({status.dwCurrentState})"
                };
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    private static void TryStopIfInstalled()
    {
        IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero) return;

        try
        {
            IntPtr service = OpenServiceW(scm, WebGuardPaths.ServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS);
            if (service == IntPtr.Zero) return;
            try
            {
                StopServiceAndWait(service);
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    private static void WaitForInstalledProcessExit(string targetExe)
    {
        string exeName = Path.GetFileNameWithoutExtension(targetExe);
        foreach (var proc in System.Diagnostics.Process.GetProcessesByName(exeName))
        {
            try
            {
                string? path = proc.MainModule?.FileName;
                if (!string.IsNullOrEmpty(path) &&
                    string.Equals(Path.GetFullPath(path), Path.GetFullPath(targetExe), StringComparison.OrdinalIgnoreCase))
                {
                    proc.WaitForExit(10000);
                }
            }
            catch
            {
                // Process may have exited or belong to SYSTEM
                Thread.Sleep(300);
            }
            finally
            {
                proc.Dispose();
            }
        }
    }

    private static void CopyFileWithRetry(string source, string dest)
    {
        Exception? lastEx = null;
        for (int attempt = 0; attempt < 15; attempt++)
        {
            try
            {
                File.Copy(source, dest, overwrite: true);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                lastEx = ex;
                Thread.Sleep(300);
            }
        }

        throw new IOException($"Failed to copy '{source}' to '{dest}' after retries: {lastEx?.Message}", lastEx);
    }

    private static void WithService(uint desiredAccess, Action<IntPtr> action)
    {
        IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenSCManagerW failed.");
        }

        try
        {
            IntPtr service = OpenServiceW(scm, WebGuardPaths.ServiceName, desiredAccess);
            if (service == IntPtr.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"Service '{WebGuardPaths.ServiceName}' is not installed.");
            }

            try
            {
                action(service);
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    private static void StartServiceAndWait(IntPtr service)
    {
        if (!StartServiceW(service, 0, IntPtr.Zero))
        {
            int err = Marshal.GetLastWin32Error();
            if (err != ERROR_SERVICE_ALREADY_RUNNING)
            {
                throw new Win32Exception(err, "StartServiceW failed.");
            }
        }

        WaitForState(service, SERVICE_RUNNING, TimeSpan.FromSeconds(15));
    }

    private static void StopServiceAndWait(IntPtr service)
    {
        if (!ControlService(service, SERVICE_CONTROL_STOP, out _))
        {
            int err = Marshal.GetLastWin32Error();
            if (err == ERROR_SERVICE_NOT_ACTIVE)
            {
                return;
            }
            throw new Win32Exception(err, "ControlService(STOP) failed.");
        }

        WaitForState(service, SERVICE_STOPPED, TimeSpan.FromSeconds(15));
    }

    private static void WaitForState(IntPtr service, uint desiredState, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (QueryServiceStatus(service, out SERVICE_STATUS st) && st.dwCurrentState == desiredState)
            {
                return;
            }
            Thread.Sleep(200);
        }

        throw new TimeoutException($"Timed out waiting for service state {desiredState}.");
    }

    private static void SetDescriptionAndRecovery(IntPtr service)
    {
        var desc = new SERVICE_DESCRIPTIONW { lpDescription = WebGuardPaths.ServiceDescription };
        IntPtr descPtr = Marshal.AllocHGlobal(Marshal.SizeOf<SERVICE_DESCRIPTIONW>());
        try
        {
            Marshal.StructureToPtr(desc, descPtr, false);
            ChangeServiceConfig2W(service, SERVICE_CONFIG_DESCRIPTION, descPtr);
        }
        finally
        {
            Marshal.FreeHGlobal(descPtr);
        }

        var actions = new[]
        {
            new SC_ACTION { Type = SC_ACTION_RESTART, Delay = 2000 },
            new SC_ACTION { Type = SC_ACTION_RESTART, Delay = 5000 },
            new SC_ACTION { Type = SC_ACTION_RESTART, Delay = 10000 }
        };

        int actionSize = Marshal.SizeOf<SC_ACTION>();
        IntPtr actionsPtr = Marshal.AllocHGlobal(actionSize * actions.Length);
        IntPtr failurePtr = Marshal.AllocHGlobal(Marshal.SizeOf<SERVICE_FAILURE_ACTIONSW>());
        try
        {
            for (int i = 0; i < actions.Length; i++)
            {
                Marshal.StructureToPtr(actions[i], IntPtr.Add(actionsPtr, i * actionSize), false);
            }

            var failure = new SERVICE_FAILURE_ACTIONSW
            {
                dwResetPeriod = 86400,
                lpRebootMsg = null,
                lpCommand = null,
                cActions = (uint)actions.Length,
                lpsaActions = actionsPtr
            };
            Marshal.StructureToPtr(failure, failurePtr, false);
            ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS, failurePtr);
        }
        finally
        {
            Marshal.FreeHGlobal(actionsPtr);
            Marshal.FreeHGlobal(failurePtr);
        }
    }

    private static void RegisterTrayAutoRun(string exePath)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", writable: true);
            key?.SetValue(WebGuardPaths.TrayRunValueName, $"\"{exePath}\" --tray", RegistryValueKind.String);
        }
        catch
        {
            // Best effort
        }
    }

    private static void UnregisterTrayAutoRun()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", writable: true);
            key?.DeleteValue(WebGuardPaths.TrayRunValueName, throwOnMissingValue: false);
        }
        catch
        {
            // Best effort
        }
    }

    private static void HardenServiceDacl(IntPtr service)
    {
        // Only SYSTEM (SY) and Administrators (BA) have full control; Interactive/Authenticated users get read-only query status
        const string serviceSddl = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)";
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(serviceSddl, SDDL_REVISION_1, out IntPtr pSd, out _))
        {
            try
            {
                SetServiceObjectSecurity(service, DACL_SECURITY_INFORMATION, pSd);
            }
            finally
            {
                LocalFree(pSd);
            }
        }
    }
}

