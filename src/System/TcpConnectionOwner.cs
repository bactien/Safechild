using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace WebGuard.SystemInfo;

/// <summary>
/// Maps an accepted loopback TCP client endpoint (connected to WebGuard's local proxy)
/// to the originating Windows process PID and its Security Identifier (SID) + Username.
/// </summary>
public static class TcpConnectionOwner
{
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TOKEN_QUERY = 0x0008;
    private const int TokenUser = 1;
    private const int ERROR_INSUFFICIENT_BUFFER = 122;

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucLocalAddr;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucRemoteAddr;
        public uint dwRemoteScopeId;
        public uint dwRemotePort;
        public uint dwState;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SID_AND_ATTRIBUTES
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_USER
    {
        public SID_AND_ATTRIBUTES User;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        IntPtr TokenHandle,
        int TokenInformationClass,
        IntPtr TokenInformation,
        int TokenInformationLength,
        out int ReturnLength);

    public static bool TryGetOwner(IPEndPoint clientEndPoint, int proxyPort, out uint pid, out string sid, out string username)
    {
        pid = 0;
        sid = string.Empty;
        username = "UNKNOWN";

        int clientPort = clientEndPoint.Port;
        uint foundPid = clientEndPoint.AddressFamily == AddressFamily.InterNetworkV6
            ? FindPidV6(clientPort, proxyPort)
            : FindPidV4(clientPort, proxyPort);

        if (foundPid == 0)
        {
            // Retry IPv4/IPv6 dual-stack fallback just in case socket mapped v4->v6
            foundPid = clientEndPoint.AddressFamily == AddressFamily.InterNetworkV6
                ? FindPidV4(clientPort, proxyPort)
                : FindPidV6(clientPort, proxyPort);
        }

        if (foundPid == 0)
        {
            return false;
        }

        pid = foundPid;
        return TryGetProcessUser(foundPid, out sid, out username);
    }

    public static bool TryGetProcessUser(uint pid, out string sidString, out string username)
    {
        sidString = string.Empty;
        username = "UNKNOWN";

        IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProcess == IntPtr.Zero)
        {
            return false;
        }

        IntPtr hToken = IntPtr.Zero;
        IntPtr tokenInfo = IntPtr.Zero;

        try
        {
            if (!OpenProcessToken(hProcess, TOKEN_QUERY, out hToken))
            {
                return false;
            }

            GetTokenInformation(hToken, TokenUser, IntPtr.Zero, 0, out int len);
            if (len <= 0)
            {
                return false;
            }

            tokenInfo = Marshal.AllocHGlobal(len);
            if (!GetTokenInformation(hToken, TokenUser, tokenInfo, len, out _))
            {
                return false;
            }

            var tokenUser = Marshal.PtrToStructure<TOKEN_USER>(tokenInfo);
            var sid = new SecurityIdentifier(tokenUser.User.Sid);
            sidString = sid.Value;

            try
            {
                string account = sid.Translate(typeof(NTAccount)).Value;
                int slash = account.IndexOf('\\');
                username = slash >= 0 ? account[(slash + 1)..] : account;
            }
            catch
            {
                username = sidString;
            }

            return true;
        }
        finally
        {
            if (tokenInfo != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(tokenInfo);
            }
            if (hToken != IntPtr.Zero)
            {
                CloseHandle(hToken);
            }
            CloseHandle(hProcess);
        }
    }

    private static uint FindPidV4(int clientPort, int proxyPort)
    {
        int size = 0;
        uint res = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (res != ERROR_INSUFFICIENT_BUFFER && size <= 0)
        {
            return 0;
        }

        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != 0)
            {
                return 0;
            }

            int numEntries = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

            for (int i = 0; i < numEntries; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                int localPort = DecodeNetworkPort(row.dwLocalPort);
                int remotePort = DecodeNetworkPort(row.dwRemotePort);

                if (localPort == clientPort && remotePort == proxyPort)
                {
                    return row.dwOwningPid;
                }

                rowPtr = IntPtr.Add(rowPtr, rowSize);
            }

            return 0;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static uint FindPidV6(int clientPort, int proxyPort)
    {
        int size = 0;
        uint res = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
        if (res != ERROR_INSUFFICIENT_BUFFER && size <= 0)
        {
            return 0;
        }

        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) != 0)
            {
                return 0;
            }

            int numEntries = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>();

            for (int i = 0; i < numEntries; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(rowPtr);
                int localPort = DecodeNetworkPort(row.dwLocalPort);
                int remotePort = DecodeNetworkPort(row.dwRemotePort);

                if (localPort == clientPort && remotePort == proxyPort)
                {
                    return row.dwOwningPid;
                }

                rowPtr = IntPtr.Add(rowPtr, rowSize);
            }

            return 0;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static int DecodeNetworkPort(uint rawPort)
    {
        return (ushort)IPAddress.NetworkToHostOrder((short)(rawPort & 0xFFFF));
    }
}

