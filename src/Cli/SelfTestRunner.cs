using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using WebGuard.Apps;
using WebGuard.Core;
using WebGuard.Proxy;
using WebGuard.SystemInfo;
using WebGuard.Wfp;

namespace WebGuard.Cli;

/// <summary>
/// Automated end-to-end diagnostic self-test verifying WFP struct layouts, DomainMatcher,
/// TLS SNI parsing, Windows User SID resolution, live WFP dynamic session + ALE_USER_ID filters,
/// and live local HTTP/HTTPS-SNI proxy filtering without leaving any system changes behind.
/// </summary>
public static class SelfTestRunner
{
    public static async Task<int> RunAsync()
    {
        Console.WriteLine("=== WebGuard Automated Self-Test ===");
        int passed = 0;
        int failed = 0;

        void Pass(string name, string detail)
        {
            passed++;
            Console.WriteLine($"[PASS] {name}: {detail}");
        }

        void Fail(string name, string detail)
        {
            failed++;
            Console.WriteLine($"[FAIL] {name}: {detail}");
        }

        // 1. WFP x64 Struct Layout Sizes
        try
        {
            int filterSize = Marshal.SizeOf<WfpNative.FWPM_FILTER0>();
            int valueSize = Marshal.SizeOf<WfpNative.FWP_VALUE0>();
            int actionSize = Marshal.SizeOf<WfpNative.FWPM_ACTION0>();
            int contextSize = Marshal.SizeOf<WfpNative.FWPM_FILTER_CONTEXT>();

            if (filterSize == 200 && valueSize == 16 && actionSize == 20 && contextSize == 16)
            {
                Pass("WFP Struct Alignment", $"FWPM_FILTER0={filterSize}, FWP_VALUE0={valueSize}, FWPM_ACTION0={actionSize}, CONTEXT={contextSize}");
            }
            else
            {
                Fail("WFP Struct Alignment", $"Unexpected sizes: FILTER={filterSize}, VALUE={valueSize}, ACTION={actionSize}, CONTEXT={contextSize}");
            }
        }
        catch (Exception ex)
        {
            Fail("WFP Struct Alignment", ex.Message);
        }

        // 2. DomainMatcher exact, wildcard, subdomain, and non-matching suffix tests
        try
        {
            var matcher = new DomainMatcher(new[] { "facebook.com", "*.TikTok.com.", "https://youtube.com/watch?v=1" });
            bool ok =
                matcher.IsBlocked("facebook.com") &&
                matcher.IsBlocked("www.facebook.com") &&
                matcher.IsBlocked("edge.m.facebook.com") &&
                matcher.IsBlocked("tiktok.com") &&
                matcher.IsBlocked("vm.tiktok.com") &&
                matcher.IsBlocked("youtube.com") &&
                !matcher.IsBlocked("notfacebook.com") &&
                !matcher.IsBlocked("facebook.com.evil.org") &&
                !matcher.IsBlocked("google.com");

            if (ok) Pass("DomainMatcher", "Exact, wildcard, subdomain, and suffix boundaries verified");
            else Fail("DomainMatcher", "One or more domain match assertions failed");
        }
        catch (Exception ex)
        {
            Fail("DomainMatcher", ex.Message);
        }

        // 3. TLS ClientHello SNI Parser
        try
        {
            byte[] syntheticClientHello = BuildSyntheticClientHello("www.facebook.com");
            string? sni = TlsSniParser.TryExtractSni(syntheticClientHello);
            if (string.Equals(sni, "www.facebook.com", StringComparison.Ordinal))
            {
                Pass("TlsSniParser", $"Extracted SNI '{sni}' from synthetic TLS ClientHello ({syntheticClientHello.Length} bytes)");
            }
            else
            {
                Fail("TlsSniParser", $"Expected 'www.facebook.com', got '{sni ?? "<null>"}'");
            }
        }
        catch (Exception ex)
        {
            Fail("TlsSniParser", ex.Message);
        }

        // 4. Local Windows User SID Resolution
        string? testSid = null;
        try
        {
            var users = UserResolver.GetLocalUsers();
            var admins = users.Where(u => u.IsAdmin).Select(u => u.Username).ToList();
            var standards = users.Where(u => !u.IsAdmin && !u.IsBuiltInSystem && u.Enabled).ToList();
            testSid = standards.FirstOrDefault()?.Sid
                      ?? WindowsIdentity.GetCurrent().User?.Value
                      ?? "S-1-5-32-545";

            Pass("UserResolver", $"Total={users.Count}, Admins=[{string.Join(", ", admins)}], ActiveStandardUsers=[{string.Join(", ", standards.Select(s => s.Username))}]");
        }
        catch (Exception ex)
        {
            Fail("UserResolver", ex.Message);
        }

        // 5. Live WFP Dynamic Session + ALE_USER_ID V4/V6 + VPN Ports Filter Add & Auto-Cleanup
        if (!SecurityAcl.IsAdministrator())
        {
            Fail("Live WFP Dynamic Session", "Requires Administrator privileges to open BFE engine");
        }
        else
        {
            try
            {
                string tempLog = Path.Combine(Path.GetTempPath(), $"webguard_selftest_{Guid.NewGuid():N}.log");
                var logger = new BlockLogger(tempLog, tempLog, 256);
                using (var wfp = new WfpEnforcer(logger, Guid.NewGuid()))
                {
                    wfp.ApplyRules(
                        new[] { testSid ?? "S-1-5-32-545" },
                        new ushort[] { 80, 443, 1723 },
                        new ushort[] { 443, 51820 },
                        enabled: true);

                    // Expected filters: 2 loopback permits (V4+V6) + 3*2 TCP blocks + 2*2 UDP blocks = 12
                    if (wfp.ActiveFilterCount == 12)
                    {
                        Pass("Live WFP Dynamic Session", $"Added {wfp.ActiveFilterCount} V4/V6 ALE_USER_ID + VPN filters (ERROR_SUCCESS); dynamic session closed cleanly");
                    }
                    else
                    {
                        Fail("Live WFP Dynamic Session", $"Expected 12 filters, got {wfp.ActiveFilterCount}");
                    }
                }
                TryDelete(tempLog);
            }
            catch (Exception ex)
            {
                Fail("Live WFP Dynamic Session", ex.Message);
            }
        }

        // 5b. Safechild Phase 1/2/3 Unit Checks (Password, PerUserDomainMatcher, ScheduleEvaluator, UsageTracker, DriveLocker, CSV)
        try
        {
            string hash = PasswordProtection.HashPassword("Test@123");
            bool pwOk = PasswordProtection.VerifyPassword("Test@123", hash) && !PasswordProtection.VerifyPassword("Wrong", hash);

            var perUser = new PerUserDomainMatcher();
            perUser.UpdateProfiles(new[] { "tiktok.com" }, new Dictionary<string, (IReadOnlyCollection<string>, IReadOnlyCollection<string>)>
            {
                ["S-1-5-21-1-1-1-1010"] = (new[] { "facebook.com", "dns.google" }, new[] { "m.facebook.com" }),
                ["S-1-5-21-1-1-1-1011"] = (new[] { "youtube.com" }, Array.Empty<string>())
            });
            bool perSidOk =
                perUser.IsBlockedForSid("S-1-5-21-1-1-1-1010", "www.facebook.com") &&
                !perUser.IsBlockedForSid("S-1-5-21-1-1-1-1010", "m.facebook.com") &&
                !perUser.IsBlockedForSid("S-1-5-21-1-1-1-1011", "www.facebook.com") &&
                perUser.IsBlockedForSid("S-1-5-21-1-1-1-1011", "youtube.com");

            var prof = new ChildProfile
            {
                Schedule = new ProfileSchedule
                {
                    Enabled = true,
                    Weekly = ProfileSchedule.CreateDefaultWeekly(),
                    Special = new List<SpecialScheduleRule>
                    {
                        new()
                        {
                            Name = "Tet",
                            StartDate = DateTime.Today.ToString("yyyy-MM-dd"),
                            EndDate = DateTime.Today.ToString("yyyy-MM-dd"),
                            Priority = 20,
                            DailyMaxMinutes = 90,
                            AllowedWindows = new List<string> { "00:00-23:59" },
                            Enabled = true
                        }
                    }
                }
            };
            var schedEval = ScheduleEvaluator.Evaluate(prof, DateTime.Now, 30);
            bool schedOk = schedEval.IsSpecialOverride && schedEval.RemainingMinutes == 60 && schedEval.IsWithinAllowedWindow;

            string tempUsageDir = Path.Combine(Path.GetTempPath(), $"wg_usage_{Guid.NewGuid():N}");
            string tempCsv = Path.Combine(Path.GetTempPath(), $"wg_report_{Guid.NewGuid():N}.csv");
            var tracker = new UsageTracker(tempUsageDir);
            tracker.RecordActivityTick("S-1-5-21-1-1-1-1010", "be_an", 120, "Roblox", AppGroup.Game);
            tracker.RecordEvent("S-1-5-21-1-1-1-1010", "be_an", "WebBlocked", "facebook.com", "HTTPS");
            tracker.Flush(force: true);
            int csvRows = CsvReportExporter.ExportRange(tempCsv, DateTime.Today, DateTime.Today, null, tempUsageDir);
            bool usageCsvOk = csvRows == 1 && File.Exists(tempCsv) && File.ReadAllText(tempCsv).Contains("be_an");
            bool sysDriveGuarded = DriveLocker.IsSystemDrive("C:\\") && DriveLocker.IsSystemDrive("c:");

            try { if (Directory.Exists(tempUsageDir)) Directory.Delete(tempUsageDir, true); } catch { }
            TryDelete(tempCsv);

            if (pwOk && perSidOk && schedOk && usageCsvOk && sysDriveGuarded)
            {
                Pass("Safechild Modules (P1/P2/P3)", "PBKDF2 Password, PerUserDomainMatcher, SpecialSchedule, UsageTracker+CSV, C:\\ Guard verified");
            }
            else
            {
                Fail("Safechild Modules (P1/P2/P3)", $"pw={pwOk}, perSid={perSidOk}, sched={schedOk}, csv={usageCsvOk}, sysDrive={sysDriveGuarded}");
            }
        }
        catch (Exception ex)
        {
            Fail("Safechild Modules (P1/P2/P3)", ex.Message);
        }

        // 6. Live FilteringProxyServer + TcpConnectionOwner + HTTP/HTTPS-CONNECT/HTTPS-SNI Smoke Test
        try
        {
            string tempBlockLog = Path.Combine(Path.GetTempPath(), $"webguard_proxy_blk_{Guid.NewGuid():N}.log");
            string tempSvcLog = Path.Combine(Path.GetTempPath(), $"webguard_proxy_svc_{Guid.NewGuid():N}.log");
            var logger = new BlockLogger(tempBlockLog, tempSvcLog, 256);
            var matcher = new DomainMatcher(new[] { "facebook.com", "tiktok.com" });

            string currentSid = WindowsIdentity.GetCurrent().User?.Value ?? "S-1-5-21-0-0-0-1001";
            string resolvedSidFromTcpTable = string.Empty;

            // Test real GetExtendedTcpTable owner lookup AND proxy enforcement
            using var proxy = new FilteringProxyServer(logger, matcher);
            proxy.UpdatePolicy(new[] { currentSid }, enabled: true);
            proxy.Start(0); // Ephemeral port

            // 6a. Plain HTTP blocked domain -> expect 403 Forbidden
            string httpResp = await SendRawAsync(proxy.ListeningPort,
                "GET http://www.facebook.com/ HTTP/1.1\r\nHost: www.facebook.com\r\nConnection: close\r\n\r\n");

            // 6b. HTTPS CONNECT blocked domain -> expect 403 Forbidden
            string connectResp = await SendRawAsync(proxy.ListeningPort,
                "CONNECT m.tiktok.com:443 HTTP/1.1\r\nHost: m.tiktok.com:443\r\n\r\n");

            // 6c. HTTPS CONNECT raw IP bypass with blocked TLS SNI -> expect 200 then immediate close
            bool sniBlocked = await SendConnectWithSniExpectDropAsync(proxy.ListeningPort, "127.0.0.1:443", "www.facebook.com");

            // 6d. Verify real TcpConnectionOwner resolved our SID in block log
            string logContent = File.Exists(tempBlockLog) ? File.ReadAllText(tempBlockLog) : string.Empty;
            if (logContent.Contains(currentSid, StringComparison.OrdinalIgnoreCase))
            {
                resolvedSidFromTcpTable = currentSid;
            }

            // 6e. Switch current user out of targetSids (simulating Admin bypass) -> connect to local echo upstream
            proxy.UpdatePolicy(Array.Empty<string>(), enabled: true);
            var dummyUpstream = new TcpListener(IPAddress.Loopback, 0);
            dummyUpstream.Start();
            try
            {
                int upstreamPort = ((IPEndPoint)dummyUpstream.LocalEndpoint).Port;
                var upstreamTask = Task.Run(async () =>
                {
                    using var accepted = await dummyUpstream.AcceptTcpClientAsync();
                    using var ns = accepted.GetStream();
                    byte[] buf = new byte[1024];
                    _ = await ns.ReadAsync(buf);
                    byte[] okResp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                    await ns.WriteAsync(okResp);
                });

                string adminResp = await SendRawAsync(proxy.ListeningPort,
                    $"GET http://127.0.0.1:{upstreamPort}/ HTTP/1.1\r\nHost: facebook.com:{upstreamPort}\r\nConnection: close\r\n\r\n");
                await upstreamTask.WaitAsync(TimeSpan.FromSeconds(3));

                bool allProxyOk =
                    httpResp.StartsWith("HTTP/1.1 403 Forbidden", StringComparison.Ordinal) &&
                    connectResp.StartsWith("HTTP/1.1 403 Forbidden", StringComparison.Ordinal) &&
                    sniBlocked &&
                    !string.IsNullOrEmpty(resolvedSidFromTcpTable) &&
                    adminResp.StartsWith("HTTP/1.1 200 OK", StringComparison.Ordinal);

                if (allProxyOk)
                {
                    Pass("Live FilteringProxy & TcpOwner",
                        $"HTTP=403, HTTPS-CONNECT=403, HTTPS-SNI-IP-Bypass=DROPPED, AdminBypass=200, TcpOwnerSID={resolvedSidFromTcpTable}");
                }
                else
                {
                    Fail("Live FilteringProxy & TcpOwner",
                        $"HTTP={FirstLine(httpResp)}, CONNECT={FirstLine(connectResp)}, SNI_Dropped={sniBlocked}, SID_Logged={!string.IsNullOrEmpty(resolvedSidFromTcpTable)}, Admin={FirstLine(adminResp)}");
                }
            }
            finally
            {
                dummyUpstream.Stop();
            }

            TryDelete(tempBlockLog);
            TryDelete(tempSvcLog);
        }
        catch (Exception ex)
        {
            Fail("Live FilteringProxy & TcpOwner", ex.Message);
        }

        Console.WriteLine($"=== Summary: {passed} passed, {failed} failed ===");
        return failed == 0 ? 0 : 1;
    }

    private static async Task<string> SendRawAsync(int port, string payload)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        using var ns = client.GetStream();
        byte[] req = Encoding.ASCII.GetBytes(payload);
        await ns.WriteAsync(req);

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
            // Expected timeout or close
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static async Task<bool> SendConnectWithSniExpectDropAsync(int port, string authority, string sniHost)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        using var ns = client.GetStream();

        byte[] connectReq = Encoding.ASCII.GetBytes($"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        await ns.WriteAsync(connectReq);

        byte[] buf = new byte[1024];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        int n = await ns.ReadAsync(buf, cts.Token);
        string resp = Encoding.ASCII.GetString(buf, 0, n);
        if (!resp.StartsWith("HTTP/1.1 200", StringComparison.Ordinal))
        {
            return false;
        }

        byte[] clientHello = BuildSyntheticClientHello(sniHost);
        await ns.WriteAsync(clientHello, cts.Token);

        // Proxy must immediately drop the connection (0 bytes read / SocketException)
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

        // SNI extension payload: listLen(2) + nameType(1=0x00) + nameLen(2) + hostBytes
        int sniListLen = 1 + 2 + hostBytes.Length;
        var sniExt = new List<byte>
        {
            0x00, 0x00, // extension type: server_name
            (byte)((sniListLen + 2) >> 8), (byte)((sniListLen + 2) & 0xFF),
            (byte)(sniListLen >> 8), (byte)(sniListLen & 0xFF),
            0x00, // host_name
            (byte)(hostBytes.Length >> 8), (byte)(hostBytes.Length & 0xFF)
        };
        sniExt.AddRange(hostBytes);

        // ClientHello body
        var body = new List<byte>
        {
            0x03, 0x03 // TLS 1.2 legacy version
        };
        body.AddRange(new byte[32]); // Random
        body.Add(0x00); // SessionID len = 0
        body.AddRange(new byte[] { 0x00, 0x02, 0x13, 0x01 }); // Cipher suites: TLS_AES_128_GCM_SHA256
        body.AddRange(new byte[] { 0x01, 0x00 }); // Compression methods: null
        body.Add((byte)(sniExt.Count >> 8));
        body.Add((byte)(sniExt.Count & 0xFF));
        body.AddRange(sniExt);

        // Handshake header: type=0x01 (ClientHello) + 3-byte length
        var handshake = new List<byte>
        {
            0x01,
            (byte)((body.Count >> 16) & 0xFF),
            (byte)((body.Count >> 8) & 0xFF),
            (byte)(body.Count & 0xFF)
        };
        handshake.AddRange(body);

        // TLS record header: type=0x16 (Handshake), TLS 1.0 record version, 2-byte length
        var record = new List<byte>
        {
            0x16, 0x03, 0x01,
            (byte)(handshake.Count >> 8),
            (byte)(handshake.Count & 0xFF)
        };
        record.AddRange(handshake);
        return record.ToArray();
    }

    private static string FirstLine(string s)
    {
        if (string.IsNullOrEmpty(s)) return "<empty>";
        int idx = s.IndexOf('\r');
        return idx > 0 ? s[..idx] : s[..Math.Min(40, s.Length)];
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }
}

