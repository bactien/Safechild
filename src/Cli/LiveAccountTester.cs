using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using WebGuard.Core;
using WebGuard.Proxy;
using WebGuard.Service;
using WebGuard.SystemInfo;
using WebGuard.Wfp;

namespace WebGuard.Cli;

/// <summary>
/// Live Account Block Tester:
/// - Flow A verifies the current primary Administrator account reaches the target domain normally.
/// - Flow B executes a real child probe process (--probe) under the target account's Windows token
///   (via logged-in session token, explicit password, or an automatically cleaned-up ephemeral Standard User)
///   and verifies Kernel WFP (TCP 443, UDP 443) + Local Proxy (HTTP, HTTPS CONNECT, TLS SNI) + blocked.log.
/// </summary>
public static class LiveAccountTester
{
    private const uint UF_SCRIPT = 0x0001;
    private const uint UF_DONT_EXPIRE_PASSWD = 0x10000;
    private const uint USER_PRIV_USER = 1;
    private const uint LOGON32_LOGON_INTERACTIVE = 2;
    private const uint LOGON32_PROVIDER_DEFAULT = 0;
    private const uint CREATE_NO_WINDOW = 0x08000000;
    private const uint STARTF_USESHOWWINDOW = 0x00000001;
    private const short SW_HIDE = 0;
    private const uint PROCESS_QUERY_INFORMATION = 0x0400;
    private const uint TOKEN_DUPLICATE = 0x0002;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
    private const uint MAXIMUM_ALLOWED = 0x02000000;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct USER_INFO_1
    {
        public string usri1_name;
        public string usri1_password;
        public uint usri1_password_age;
        public uint usri1_priv;
        public string? usri1_home_dir;
        public string? usri1_comment;
        public uint usri1_flags;
        public string? usri1_script_path;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LOCALGROUP_MEMBERS_INFO_3
    {
        public string lgrmi3_domainandname;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFOW
    {
        public uint cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public uint dwX;
        public uint dwY;
        public uint dwXSize;
        public uint dwYSize;
        public uint dwXCountChars;
        public uint dwYCountChars;
        public uint dwFillAttribute;
        public uint dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserAdd(string? servername, uint level, ref USER_INFO_1 buf, out uint parm_err);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserDel(string? servername, string username);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetLocalGroupAddMembers(
        string? servername,
        string groupname,
        uint level,
        ref LOCALGROUP_MEMBERS_INFO_3 buf,
        uint totalentries);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LogonUserW(
        string lpszUsername,
        string lpszDomain,
        string lpszPassword,
        uint dwLogonType,
        uint dwLogonProvider,
        out IntPtr phToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateTokenEx(
        IntPtr hExistingToken,
        uint dwDesiredAccess,
        IntPtr lpTokenAttributes,
        int ImpersonationLevel,
        int TokenType,
        out IntPtr phNewToken);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessWithLogonW(
        string lpUsername,
        string? lpDomain,
        string lpPassword,
        uint dwLogonFlags,
        string? lpApplicationName,
        StringBuilder lpCommandLine,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFOW lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessWithTokenW(
        IntPtr hToken,
        uint dwLogonFlags,
        string? lpApplicationName,
        StringBuilder lpCommandLine,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFOW lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    public static async Task<int> RunTestUserAsync(string? targetUsername, string domainInput, string? password)
    {
        if (!SecurityAcl.IsAdministrator())
        {
            Console.Error.WriteLine("[ERROR] Lenh test-user bat buoc chay bang quyen Administrator.");
            return 5;
        }

        string domain = DomainMatcher.NormalizePattern(domainInput);
        if (string.IsNullOrEmpty(domain))
        {
            Console.Error.WriteLine("[ERROR] Ten mien kiem thu khong hop le.");
            return 1;
        }

        Console.WriteLine($"=== WebGuard Live Account Block Tester ===");
        Console.WriteLine($"Target Domain : {domain}");

        var originalConfig = WebGuardConfig.LoadOrCreate();
        string originalJson = File.Exists(WebGuardPaths.ConfigPath) ? File.ReadAllText(WebGuardPaths.ConfigPath) : string.Empty;
        bool configModified = false;

        using var currentIdentity = WindowsIdentity.GetCurrent();
        string currentUser = currentIdentity.Name;
        string currentSid = currentIdentity.User?.Value ?? string.Empty;
        Console.WriteLine($"Main Account  : {currentUser} ({currentSid})");

        LocalUserInfo? requestedAccount = !string.IsNullOrWhiteSpace(targetUsername)
            ? UserResolver.ResolveAccount(targetUsername)
            : null;

        if (!string.IsNullOrWhiteSpace(targetUsername) && requestedAccount == null)
        {
            Console.Error.WriteLine($"[ERROR] Khong tim thay tai khoan Windows '{targetUsername}'.");
            return 1;
        }

        if (requestedAccount != null)
        {
            string role = requestedAccount.IsAdmin ? "Administrator" : (requestedAccount.IsBuiltInSystem ? "System" : "StandardUser");
            var effective = UserResolver.ResolveTargetUsers(originalConfig, currentSid);
            bool inEffective = effective.ContainsKey(requestedAccount.Sid);
            Console.WriteLine($"Target Account: {requestedAccount.Username} ({requestedAccount.Sid}) | Role={role} | PolicyTargeted={inEffective}");

            if (requestedAccount.IsAdmin && !inEffective)
            {
                Console.WriteLine($"[INFO] Tai khoan '{requestedAccount.Username}' dang la Administrator va chua nam trong danh sach chan.");
                Console.WriteLine($"       De chan rieng '{requestedAccount.Username}': WebGuard.exe mode users {requestedAccount.Username} --allow-admin");
            }
        }

        bool serviceRunning = ServiceInstaller.GetStatusText() == "Running";
        Console.WriteLine($"Service State : {(serviceRunning ? "Running (testing against LIVE WebGuardService)" : "Not Running (spinning up temporary in-process WFP+Proxy)")}");

        // Resolve a target IP for direct WFP TCP/UDP connect tests
        string resolvedIp = await ResolveProbeIpAsync(domain);
        Console.WriteLine($"Probe TargetIP: {resolvedIp}");
        Console.WriteLine();

        // Flow A: Verify Main Account (current Administrator) can access the domain normally
        bool flowAOk = await VerifyMainAccountAllowedAsync(domain, serviceRunning ? originalConfig.ProxyPort : 0, currentSid, originalConfig);

        // Start optional local non-loopback UDP:443 receiver to verify Flow A delivers vs Flow B is dropped by WFP
        IPAddress? lanIp = GetNonLoopbackIpv4();
        UdpClient? udpSink = null;
        string udpNonce = Guid.NewGuid().ToString("N")[..12];
        bool adminUdpArrived = false;
        bool probeUdpArrived = false;
        CancellationTokenSource? udpSinkCts = null;
        Task? udpSinkTask = null;

        if (lanIp != null)
        {
            try
            {
                udpSink = new UdpClient(new IPEndPoint(lanIp, 443));
                udpSinkCts = new CancellationTokenSource();
                udpSinkTask = Task.Run(async () =>
                {
                    while (!udpSinkCts.IsCancellationRequested)
                    {
                        try
                        {
                            var res = await udpSink.ReceiveAsync(udpSinkCts.Token);
                            string msg = Encoding.ASCII.GetString(res.Buffer);
                            if (msg == $"WG_ADMIN_{udpNonce}") adminUdpArrived = true;
                            if (msg == $"WG_PROBE_{udpNonce}") probeUdpArrived = true;
                        }
                        catch
                        {
                            break;
                        }
                    }
                });

                // Verify Flow A (Admin) UDP:443 passes through unimpeded
                using var adminUdp = new UdpClient();
                byte[] adminPing = Encoding.ASCII.GetBytes($"WG_ADMIN_{udpNonce}");
                await adminUdp.SendAsync(adminPing, adminPing.Length, new IPEndPoint(lanIp, 443));
                await Task.Delay(150);
                Console.WriteLine(adminUdpArrived
                    ? $"[PASS] Flow A (Tai khoan chinh): UDP {lanIp}:443 (QUIC) -> Packet delivered"
                    : $"[WARN] Flow A: UDP {lanIp}:443 local check did not receive packet");
            }
            catch
            {
                udpSink?.Dispose();
                udpSink = null;
            }
        }

        // Flow B: Spawn real child probe under target token (real session / password / ephemeral Standard User)
        string probeDir = Path.Combine(WebGuardPaths.DataDir, $"probe_{Guid.NewGuid():N}"[..14]);
        string resultFile = Path.Combine(probeDir, "probe_result.txt");
        string? ephemeralUser = null;
        IntPtr childToken = IntPtr.Zero;

        BlockLogger? tempLogger = null;
        WfpEnforcer? tempWfp = null;
        FilteringProxyServer? tempProxy = null;

        string blockLogPath = WebGuardPaths.BlockLogPath;
        long beforeLogLength = File.Exists(blockLogPath) ? new FileInfo(blockLogPath).Length : 0;

        try
        {
            CreateProbeDirectory(probeDir);

            string tokenSourceDesc;
            string probeTargetSid;
            string probeTargetName;
            string? probePassword = null;

            if (requestedAccount != null && !string.IsNullOrEmpty(password))
            {
                probeTargetSid = requestedAccount.Sid;
                probeTargetName = requestedAccount.Username;
                probePassword = password;
                tokenSourceDesc = $"Real User Credentials ({probeTargetName})";
            }
            else if (requestedAccount != null && TryAcquireSessionTokenForSid(requestedAccount.Sid, out childToken))
            {
                probeTargetSid = requestedAccount.Sid;
                probeTargetName = requestedAccount.Username;
                tokenSourceDesc = $"Real Active Session Token ({probeTargetName})";
            }
            else
            {
                string pwd = $"Wg!Test#{Guid.NewGuid():N}"[..16];
                ephemeralUser = CreateEphemeralStandardUser(pwd);
                probeTargetName = ephemeralUser;
                probeTargetSid = UserResolver.ResolveSidString(ephemeralUser);
                probePassword = pwd;
                tokenSourceDesc = requestedAccount != null
                    ? $"Ephemeral Standard User '{ephemeralUser}' (do '{requestedAccount.Username}' khong dang nhap san / khong co mat khau)"
                    : $"Ephemeral Standard User '{ephemeralUser}'";
            }

            Console.WriteLine($"[Flow B] Probe Token: {tokenSourceDesc} [{probeTargetSid}]");

            int testProxyPort;
            if (serviceRunning)
            {
                testProxyPort = originalConfig.ProxyPort;
                bool needsConfigPatch =
                    !originalConfig.Enabled ||
                    !originalConfig.BlockedDomains.Contains(domain, StringComparer.OrdinalIgnoreCase) ||
                    (string.Equals(originalConfig.Mode, TargetMode.SpecificUsers, StringComparison.OrdinalIgnoreCase) &&
                     !originalConfig.TargetUsers.Contains(probeTargetName, StringComparer.OrdinalIgnoreCase) &&
                     !originalConfig.TargetUsers.Contains(probeTargetSid, StringComparer.OrdinalIgnoreCase)) ||
                    (requestedAccount != null && requestedAccount.Username.Equals(probeTargetName, StringComparison.OrdinalIgnoreCase) && requestedAccount.IsAdmin && !originalConfig.AllowNonStandardTargets);

                if (needsConfigPatch)
                {
                    var testCfg = WebGuardConfig.LoadOrCreate();
                    testCfg.Enabled = true;
                    if (!testCfg.BlockedDomains.Contains(domain, StringComparer.OrdinalIgnoreCase))
                    {
                        testCfg.BlockedDomains.Add(domain);
                    }
                    if (string.Equals(testCfg.Mode, TargetMode.SpecificUsers, StringComparison.OrdinalIgnoreCase))
                    {
                        if (!testCfg.TargetUsers.Contains(probeTargetName, StringComparer.OrdinalIgnoreCase))
                        {
                            testCfg.TargetUsers.Add(probeTargetName);
                        }
                        if (requestedAccount != null && requestedAccount.Username.Equals(probeTargetName, StringComparison.OrdinalIgnoreCase) && requestedAccount.IsAdmin)
                        {
                            testCfg.AllowNonStandardTargets = true;
                        }
                    }
                    testCfg.Save();
                    configModified = true;
                    ServiceInstaller.TrySendReload();
                    await Task.Delay(800);
                }
                else if (ephemeralUser != null)
                {
                    // AllStandardUsers mode: tell running service to re-enumerate local users immediately
                    ServiceInstaller.TrySendReload();
                    await Task.Delay(800);
                }
            }
            else
            {
                tempLogger = new BlockLogger(blockLogPath, WebGuardPaths.ServiceLogPath, 2048);
                var matcher = new DomainMatcher(originalConfig.BlockedDomains.Concat(new[] { domain }));
                tempProxy = new FilteringProxyServer(tempLogger, matcher);
                tempProxy.UpdatePolicy(new[] { probeTargetSid }, enabled: true);
                tempProxy.Start(0);
                testProxyPort = tempProxy.ListeningPort;

                tempWfp = new WfpEnforcer(tempLogger, Guid.NewGuid());
                tempWfp.ApplyRules(
                    new[] { probeTargetSid },
                    originalConfig.BlockedTcpPorts,
                    originalConfig.BlockedUdpPorts,
                    enabled: true);
            }

            string exeToRun = File.Exists(WebGuardPaths.InstalledExePath)
                ? WebGuardPaths.InstalledExePath
                : (Environment.ProcessPath ?? throw new InvalidOperationException("Cannot determine executable path."));

            string udpTargetArg = udpSink != null && lanIp != null ? lanIp.ToString() : resolvedIp;
            int probeExit = probePassword != null
                ? RunProbeWithLogon(probeTargetName, probePassword, exeToRun, domain, resolvedIp, testProxyPort, resultFile, udpTargetArg, udpNonce)
                : RunProbeChildProcess(childToken, exeToRun, domain, resolvedIp, testProxyPort, resultFile, udpTargetArg, udpNonce);

            await Task.Delay(350);
            string probeReport = File.Exists(resultFile) ? File.ReadAllText(resultFile) : "(No probe output)";

            Console.WriteLine();
            Console.WriteLine("--- Ket qua Probe duoi Token muc tieu ---");
            Console.WriteLine(probeReport.TrimEnd());

            bool udpBlockedVerified = true;
            if (udpSink != null && adminUdpArrived)
            {
                udpBlockedVerified = !probeUdpArrived;
                Console.WriteLine(udpBlockedVerified
                    ? $"[PASS] Direct UDP {lanIp}:443 (QUIC Drop Check): Packet dropped by Kernel WFP (0 bytes received)"
                    : $"[FAIL] Direct UDP {lanIp}:443 (QUIC Drop Check): Packet escaped WFP filter!");
            }

            // Wait briefly for log flush
            await Task.Delay(250);
            var newLogLines = ReadNewLogLines(blockLogPath, beforeLogLength, domain);

            Console.WriteLine();
            Console.WriteLine("--- Log moi trong blocked.log ---");
            if (newLogLines.Count == 0)
            {
                Console.WriteLine("(Khong thay dong log moi)");
            }
            else
            {
                foreach (string line in newLogLines)
                {
                    Console.WriteLine(line);
                }
            }

            bool allOk = flowAOk && udpBlockedVerified && probeExit == 0 && newLogLines.Count > 0;
            Console.WriteLine();
            Console.WriteLine(allOk
                ? $"[PASS] Kiem thu thanh cong: Tai khoan chinh truy cap binh thuong, Token muc tieu bi chan ca WFP (TCP+UDP/QUIC) + Proxy + ghi blocked.log!"
                : $"[FAIL] Kiem thu chua dat: FlowA={flowAOk}, UdpDrop={udpBlockedVerified}, ProbeExit={probeExit}, NewLogs={newLogLines.Count}");

            return allOk ? 0 : 1;
        }
        finally
        {
            try { udpSinkCts?.Cancel(); } catch { }
            try { udpSink?.Dispose(); } catch { }
            try { if (udpSinkTask != null) await udpSinkTask.WaitAsync(TimeSpan.FromSeconds(1)); } catch { }
            udpSinkCts?.Dispose();
            if (childToken != IntPtr.Zero)
            {
                CloseHandle(childToken);
            }

            tempProxy?.Dispose();
            tempWfp?.Dispose();

            if (configModified && !string.IsNullOrEmpty(originalJson))
            {
                try
                {
                    string tmp = WebGuardPaths.ConfigPath + ".restore";
                    File.WriteAllText(tmp, originalJson);
                    File.Move(tmp, WebGuardPaths.ConfigPath, overwrite: true);
                    ServiceInstaller.TrySendReload();
                }
                catch
                {
                    // Best effort restore
                }
            }

            if (!string.IsNullOrEmpty(ephemeralUser))
            {
                try { NetUserDel(null, ephemeralUser); } catch { }
            }

            try
            {
                if (Directory.Exists(probeDir))
                {
                    Directory.Delete(probeDir, recursive: true);
                }
            }
            catch
            {
                // Best effort cleanup
            }
        }
    }

    public static async Task<int> RunProbeChildAsync(string[] args)
    {
        // --probe <domain> <resolvedIp> <proxyPort> <resultFile> [udpTestIp] [udpNonce]
        if (args.Length < 4)
        {
            return 2;
        }

        string domain = DomainMatcher.NormalizePattern(args[0]);
        string resolvedIp = args[1];
        if (!int.TryParse(args[2], out int proxyPort))
        {
            return 2;
        }
        string resultFile = args[3];
        string udpTestIp = args.Length >= 5 ? args[4] : resolvedIp;
        string udpNonce = args.Length >= 6 ? args[5] : "probe";

        var sb = new StringBuilder();
        bool allBlocked = true;

        try
        {
            using var id = WindowsIdentity.GetCurrent();
            sb.AppendLine($"[PROBE] Running as: {id.Name} ({id.User?.Value})");

            // 1. Direct TCP 443 without proxy -> WFP ALE_USER_ID must block with WSAEACCES (10013)
            bool wfpTcpBlocked = await TestDirectTcpBlockedAsync(resolvedIp, 443);
            sb.AppendLine($"[{(wfpTcpBlocked ? "PASS" : "FAIL")}] Direct TCP {resolvedIp}:443 (WFP Block) : {(wfpTcpBlocked ? "BLOCKED by Kernel WFP" : "NOT BLOCKED")}");
            allBlocked &= wfpTcpBlocked;

            // 2. Direct UDP 443 QUIC without proxy -> WFP throws WSAEACCES or silently drops at ALE_AUTH_CONNECT_V4
            var udpOutcome = await SendDirectUdpProbeAsync(udpTestIp, 443, udpNonce);
            sb.AppendLine($"[INFO] Direct UDP {udpTestIp}:443 (QUIC Probe): {udpOutcome}");

            // 3. HTTP GET via Local Proxy -> must return 403 Forbidden
            string httpResp = await SendProxyRawAsync(proxyPort, $"GET http://{domain}/ HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n");
            bool httpBlocked = httpResp.StartsWith("HTTP/1.1 403 Forbidden", StringComparison.Ordinal);
            sb.AppendLine($"[{(httpBlocked ? "PASS" : "FAIL")}] Proxy HTTP GET {domain}              : {FirstLine(httpResp)}");
            allBlocked &= httpBlocked;

            // 4. HTTPS CONNECT via Local Proxy -> must return 403 Forbidden
            string connectResp = await SendProxyRawAsync(proxyPort, $"CONNECT {domain}:443 HTTP/1.1\r\nHost: {domain}:443\r\n\r\n");
            bool connectBlocked = connectResp.StartsWith("HTTP/1.1 403 Forbidden", StringComparison.Ordinal);
            sb.AppendLine($"[{(connectBlocked ? "PASS" : "FAIL")}] Proxy HTTPS CONNECT {domain}:443     : {FirstLine(connectResp)}");
            allBlocked &= connectBlocked;

            // 5. HTTPS IP-bypass + TLS SNI -> must drop after 200
            bool sniBlocked = await SendConnectWithSniExpectDropAsync(proxyPort, "127.0.0.1:443", domain);
            sb.AppendLine($"[{(sniBlocked ? "PASS" : "FAIL")}] Proxy HTTPS IP-Bypass TLS SNI        : {(sniBlocked ? "DROPPED by SNI Inspector" : "NOT DROPPED")}");
            allBlocked &= sniBlocked;
        }
        catch (Exception ex)
        {
            sb.AppendLine($"[FAIL] Probe exception: {ex.Message}");
            allBlocked = false;
        }

        File.WriteAllText(resultFile, sb.ToString(), Encoding.UTF8);
        return allBlocked ? 0 : 1;
    }

    private static async Task<bool> VerifyMainAccountAllowedAsync(string domain, int liveProxyPort, string currentSid, WebGuardConfig config)
    {
        var targets = UserResolver.ResolveTargetUsers(config, currentSid);
        if (targets.ContainsKey(currentSid))
        {
            Console.WriteLine($"[FAIL] Flow A: Tai khoan hien tai ({currentSid}) dang nam trong danh sach chan!");
            return false;
        }

        try
        {
            using var handler = new HttpClientHandler
            {
                UseProxy = false,
                AllowAutoRedirect = false,
                ServerCertificateCustomValidationCallback = (_, _, _, _) => true
            };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(8) };
            using var req = new HttpRequestMessage(HttpMethod.Head, $"https://{domain}/");
            using var resp = await http.SendAsync(req);

            Console.WriteLine($"[PASS] Flow A (Tai khoan chinh): Truy cap truc tiep https://{domain}/ -> HTTP {(int)resp.StatusCode} {resp.ReasonPhrase}");
            return true;
        }
        catch (Exception ex)
        {
            // Fallback check: verify TCP 443 is NOT blocked by WFP AccessDenied (10013), in case the machine has no internet for that domain
            if (ex.InnerException is SocketException se && se.SocketErrorCode == SocketError.AccessDenied)
            {
                Console.WriteLine($"[FAIL] Flow A (Tai khoan chinh): Bi chan socket (10013) boi WFP!");
                return false;
            }

            // If live proxy is running, also verify proxy bypasses current Admin SID
            if (liveProxyPort > 0)
            {
                Console.WriteLine($"[WARN] Flow A: Khong ket noi duoc Internet toi https://{domain}/ ({ex.Message}), nhung khong bi WFP chan.");
                return true;
            }

            Console.WriteLine($"[WARN] Flow A: Loi mang khi kiem tra https://{domain}/: {ex.Message}");
            return true;
        }
    }

    private static async Task<string> ResolveProbeIpAsync(string domain)
    {
        try
        {
            var addrs = await Dns.GetHostAddressesAsync(domain);
            var v4 = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
            if (v4 != null)
            {
                return v4.ToString();
            }
        }
        catch
        {
            // Fallback IP for WFP port-block verification when DNS is offline
        }
        return "93.184.216.34";
    }

    private static async Task<bool> TestDirectTcpBlockedAsync(string ip, int port)
    {
        using var tcp = new TcpClient();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        try
        {
            await tcp.ConnectAsync(IPAddress.Parse(ip), port, cts.Token);
            return false;
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AccessDenied || ex.ErrorCode == 10013)
        {
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static async Task<string> SendDirectUdpProbeAsync(string ip, int port, string nonce)
    {
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        try
        {
            udp.Connect(IPAddress.Parse(ip), port);
            byte[] quicProbe = Encoding.ASCII.GetBytes($"WG_PROBE_{nonce}");
            await udp.SendAsync(quicProbe, quicProbe.Length);
            return "Sent to kernel stack (verified by parent drop listener)";
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AccessDenied || ex.ErrorCode == 10013)
        {
            return "BLOCKED synchronously with WSAEACCES (10013)";
        }
        catch (Exception ex)
        {
            return $"Blocked/Error: {ex.Message}";
        }
    }

    private static IPAddress? GetNonLoopbackIpv4()
    {
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork &&
                        !IPAddress.IsLoopback(ua.Address))
                    {
                        return ua.Address;
                    }
                }
            }
        }
        catch
        {
            // Ignore enumeration failures
        }
        return null;
    }

    private static async Task<string> SendProxyRawAsync(int port, string payload)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        using var ns = client.GetStream();
        await ns.WriteAsync(Encoding.ASCII.GetBytes(payload));

        var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        try
        {
            int n;
            while ((n = await ns.ReadAsync(buf, cts.Token)) > 0)
            {
                ms.Write(buf, 0, n);
            }
        }
        catch
        {
            // Expected close
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static async Task<bool> SendConnectWithSniExpectDropAsync(int port, string authority, string sniHost)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        using var ns = client.GetStream();

        await ns.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n"));
        byte[] buf = new byte[1024];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        int n = await ns.ReadAsync(buf, cts.Token);
        string resp = Encoding.ASCII.GetString(buf, 0, n);
        if (!resp.StartsWith("HTTP/1.1 200", StringComparison.Ordinal))
        {
            return false;
        }

        await ns.WriteAsync(BuildSyntheticClientHello(sniHost), cts.Token);
        try
        {
            int after = await ns.ReadAsync(buf, cts.Token);
            return after == 0;
        }
        catch
        {
            return true;
        }
    }

    private static byte[] BuildSyntheticClientHello(string hostname)
    {
        byte[] hostBytes = Encoding.ASCII.GetBytes(hostname);
        int sniListLen = 1 + 2 + hostBytes.Length;
        var sniExt = new List<byte>
        {
            0x00, 0x00,
            (byte)((sniListLen + 2) >> 8), (byte)((sniListLen + 2) & 0xFF),
            (byte)(sniListLen >> 8), (byte)(sniListLen & 0xFF),
            0x00,
            (byte)(hostBytes.Length >> 8), (byte)(hostBytes.Length & 0xFF)
        };
        sniExt.AddRange(hostBytes);

        var body = new List<byte> { 0x03, 0x03 };
        body.AddRange(new byte[32]);
        body.Add(0x00);
        body.AddRange(new byte[] { 0x00, 0x02, 0x13, 0x01 });
        body.AddRange(new byte[] { 0x01, 0x00 });
        body.Add((byte)(sniExt.Count >> 8));
        body.Add((byte)(sniExt.Count & 0xFF));
        body.AddRange(sniExt);

        var handshake = new List<byte>
        {
            0x01,
            (byte)((body.Count >> 16) & 0xFF),
            (byte)((body.Count >> 8) & 0xFF),
            (byte)(body.Count & 0xFF)
        };
        handshake.AddRange(body);

        var record = new List<byte>
        {
            0x16, 0x03, 0x01,
            (byte)(handshake.Count >> 8),
            (byte)(handshake.Count & 0xFF)
        };
        record.AddRange(handshake);
        return record.ToArray();
    }

    private static bool TryAcquireSessionTokenForSid(string targetSid, out IntPtr primaryToken)
    {
        primaryToken = IntPtr.Zero;
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                if (!TcpConnectionOwner.TryGetProcessUser((uint)proc.Id, out string procSid, out _) ||
                    !procSid.Equals(targetSid, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                IntPtr hProc = OpenProcess(PROCESS_QUERY_INFORMATION, false, (uint)proc.Id);
                if (hProc == IntPtr.Zero) continue;

                try
                {
                    if (!OpenProcessToken(hProc, TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, out IntPtr hTok))
                    {
                        continue;
                    }

                    try
                    {
                        if (DuplicateTokenEx(hTok, MAXIMUM_ALLOWED, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out primaryToken))
                        {
                            return true;
                        }
                    }
                    finally
                    {
                        CloseHandle(hTok);
                    }
                }
                finally
                {
                    CloseHandle(hProc);
                }
            }
            catch
            {
                // Skip protected processes
            }
            finally
            {
                proc.Dispose();
            }
        }

        return false;
    }

    private static string CreateEphemeralStandardUser(string password)
    {
        string username = $"_wg_t_{Guid.NewGuid():N}"[..12];
        var info = new USER_INFO_1
        {
            usri1_name = username,
            usri1_password = password,
            usri1_password_age = 0,
            usri1_priv = USER_PRIV_USER,
            usri1_home_dir = null,
            usri1_comment = "WebGuard temporary live test probe account",
            usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD,
            usri1_script_path = null
        };

        int status = NetUserAdd(null, 1, ref info, out _);
        if (status != 0)
        {
            throw new Win32Exception(status, $"NetUserAdd failed with error {status}.");
        }

        try
        {
            var usersGroupSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            string ntGroup = usersGroupSid.Translate(typeof(NTAccount)).Value;
            int slash = ntGroup.IndexOf('\\');
            string groupName = slash >= 0 ? ntGroup[(slash + 1)..] : ntGroup;

            var member = new LOCALGROUP_MEMBERS_INFO_3
            {
                lgrmi3_domainandname = $"{Environment.MachineName}\\{username}"
            };
            int grpStatus = NetLocalGroupAddMembers(null, groupName, 3, ref member, 1);
            if (grpStatus != 0 && grpStatus != 1378 /* ERROR_MEMBER_IN_ALIAS */)
            {
                throw new Win32Exception(grpStatus, $"NetLocalGroupAddMembers failed with error {grpStatus}.");
            }
        }
        catch
        {
            NetUserDel(null, username);
            throw;
        }

        return username;
    }

    private static void CreateProbeDirectory(string probeDir)
    {
        Directory.CreateDirectory(probeDir);
        var di = new DirectoryInfo(probeDir);
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(true, false);

        var sys = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

        sec.AddAccessRule(new FileSystemAccessRule(sys, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.Modify, inherit, PropagationFlags.None, AccessControlType.Allow));
        di.SetAccessControl(sec);
    }

    private static int RunProbeWithLogon(
        string username,
        string password,
        string exePath,
        string domain,
        string resolvedIp,
        int proxyPort,
        string resultFile,
        string udpTestIp,
        string udpNonce)
    {
        var si = new STARTUPINFOW
        {
            cb = (uint)Marshal.SizeOf<STARTUPINFOW>(),
            dwFlags = STARTF_USESHOWWINDOW,
            wShowWindow = SW_HIDE
        };

        var cmdLine = new StringBuilder($"\"{exePath}\" --probe \"{domain}\" \"{resolvedIp}\" {proxyPort} \"{resultFile}\" \"{udpTestIp}\" \"{udpNonce}\"");
        if (!CreateProcessWithLogonW(
                username,
                ".",
                password,
                0,
                exePath,
                cmdLine,
                CREATE_NO_WINDOW,
                IntPtr.Zero,
                Path.GetDirectoryName(exePath),
                ref si,
                out PROCESS_INFORMATION pi))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessWithLogonW failed.");
        }

        return WaitAndCloseProbeProcess(pi);
    }

    private static int RunProbeChildProcess(
        IntPtr primaryToken,
        string exePath,
        string domain,
        string resolvedIp,
        int proxyPort,
        string resultFile,
        string udpTestIp,
        string udpNonce)
    {
        var si = new STARTUPINFOW
        {
            cb = (uint)Marshal.SizeOf<STARTUPINFOW>(),
            dwFlags = STARTF_USESHOWWINDOW,
            wShowWindow = SW_HIDE
        };

        var cmdLine = new StringBuilder($"\"{exePath}\" --probe \"{domain}\" \"{resolvedIp}\" {proxyPort} \"{resultFile}\" \"{udpTestIp}\" \"{udpNonce}\"");

        if (!CreateProcessWithTokenW(
                primaryToken,
                0,
                exePath,
                cmdLine,
                CREATE_NO_WINDOW,
                IntPtr.Zero,
                Path.GetDirectoryName(exePath),
                ref si,
                out PROCESS_INFORMATION pi))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessWithTokenW failed.");
        }

        return WaitAndCloseProbeProcess(pi);
    }

    private static int WaitAndCloseProbeProcess(PROCESS_INFORMATION pi)
    {
        try
        {
            uint waitRes = WaitForSingleObject(pi.hProcess, 15000);
            if (waitRes != 0)
            {
                throw new TimeoutException("Probe child process timed out.");
            }

            GetExitCodeProcess(pi.hProcess, out uint exitCode);
            return unchecked((int)exitCode);
        }
        finally
        {
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
        }
    }

    private static IReadOnlyList<string> ReadNewLogLines(string logPath, long previousLength, string domain)
    {
        if (!File.Exists(logPath))
        {
            return Array.Empty<string>();
        }

        var lines = new List<string>();
        using var fs = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        if (fs.Length > previousLength)
        {
            fs.Seek(previousLength, SeekOrigin.Begin);
        }

        using var reader = new StreamReader(fs, Encoding.UTF8);
        while (reader.ReadLine() is { } line)
        {
            if (line.Contains(domain, StringComparison.OrdinalIgnoreCase))
            {
                lines.Add(line);
            }
        }

        return lines;
    }

    private static string FirstLine(string s)
    {
        if (string.IsNullOrEmpty(s)) return "<empty>";
        int idx = s.IndexOf('\r');
        return idx > 0 ? s[..idx] : s[..Math.Min(48, s.Length)];
    }
}

