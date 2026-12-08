using WebGuard.Core;
using WebGuard.Service;
using WebGuard.SystemInfo;

namespace WebGuard.Cli;

/// <summary>
/// Administrator CLI for installing, managing, configuring, and monitoring WebGuard.
/// </summary>
public static class CliHandler
{
    public static async Task<int> ExecuteAsync(string[] args)
    {
        if (args.Length == 0)
        {
            PrintHelp();
            return 0;
        }

        string cmd = args[0].Trim().ToLowerInvariant();
        string[] rest = args.Skip(1).ToArray();

        try
        {
            switch (cmd)
            {
                case "help":
                case "-h":
                case "--help":
                    PrintHelp();
                    return 0;

                case "selftest":
                    return await SelfTestRunner.RunAsync();

                case "test-user":
                    return await RunTestUserCommandAsync(rest);

                case "primary-admin":
                    return SetPrimaryAdmin(rest);

                case "users":
                    ShowUsers();
                    return 0;

                case "status":
                    ShowStatus();
                    return 0;

                case "install":
                    RequireAdmin();
                    ServiceInstaller.Install();
                    Console.WriteLine($"[OK] Da cai dat va khoi chay service '{WebGuardPaths.ServiceName}'.");
                    Console.WriteLine($"     Binary : {WebGuardPaths.InstalledExePath}");
                    Console.WriteLine($"     Config : {WebGuardPaths.ConfigPath}");
                    return 0;

                case "uninstall":
                    RequireAdmin();
                    bool purge = rest.Any(a => a.Equals("--purge", StringComparison.OrdinalIgnoreCase));
                    ServiceInstaller.Uninstall(purge);
                    Console.WriteLine($"[OK] Da go cai dat service '{WebGuardPaths.ServiceName}' va khoi phuc cau hinh proxy.");
                    if (purge)
                    {
                        Console.WriteLine($"     Da xoa thu muc du lieu: {WebGuardPaths.DataDir}");
                    }
                    return 0;

                case "start":
                    RequireAdmin();
                    ServiceInstaller.Start();
                    Console.WriteLine($"[OK] Service '{WebGuardPaths.ServiceName}' dang chay.");
                    return 0;

                case "stop":
                    RequireAdmin();
                    ServiceInstaller.Stop();
                    Console.WriteLine($"[OK] Da dung service '{WebGuardPaths.ServiceName}'.");
                    return 0;

                case "restart":
                    RequireAdmin();
                    ServiceInstaller.Restart();
                    Console.WriteLine($"[OK] Da khoi dong lai service '{WebGuardPaths.ServiceName}'.");
                    return 0;

                case "reload":
                    RequireAdmin();
                    bool reloaded = ServiceInstaller.TrySendReload();
                    Console.WriteLine(reloaded
                        ? "[OK] Da gui lenh reload cau hinh toi service."
                        : "[WARN] Service hien khong chay; cau hinh se duoc ap dung khi service khoi dong.");
                    return 0;

                case "enable":
                    return SetEnabled(true);

                case "disable":
                    return SetEnabled(false);

                case "add":
                    return ModifyDomains(rest, add: true);

                case "remove":
                case "rm":
                    return ModifyDomains(rest, add: false);

                case "list":
                    RequireAdmin();
                    ShowConfig();
                    return 0;

                case "mode":
                    return SetMode(rest);

                case "whitelist":
                    return ModifyWhitelist(rest);

                case "logs":
                    RequireAdmin();
                    int lines = 40;
                    if (rest.Length > 0 && int.TryParse(rest[0], out int parsed) && parsed > 0)
                    {
                        lines = parsed;
                    }
                    ShowLogs(lines);
                    return 0;

                case "unlock-installers":
                    return UnlockInstallers(rest);

                case "emergency-unlock":
                    return EmergencyUnlock();

                case "export-csv":
                    return ExportCsv(rest);

                case "password":
                    return HandlePasswordCommand(rest);

                default:
                    Console.Error.WriteLine($"[ERROR] Lenh khong hop le: '{cmd}'. Chay 'WebGuard.exe help' de xem huong dan.");
                    return 1;
            }
        }
        catch (UnauthorizedAccessException ex)
        {
            Console.Error.WriteLine($"[ERROR] {ex.Message}");
            return 5;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ERROR] {ex.Message}");
            return 1;
        }
    }

    private static void RequireAdmin()
    {
        if (!SecurityAcl.IsAdministrator())
        {
            throw new UnauthorizedAccessException("Lenh nay bat buoc phai chay bang quyen Administrator (Run as Administrator).");
        }
    }

    private static int SetEnabled(bool enabled)
    {
        RequireAdmin();
        var config = WebGuardConfig.LoadOrCreate();
        config.Enabled = enabled;
        config.Save();
        ServiceInstaller.TrySendReload();
        Console.WriteLine(enabled ? "[OK] Da BAT che do chan web." : "[OK] Da TAM TAT che do chan web (khong can go service).");
        return 0;
    }

    private static int ModifyDomains(string[] domains, bool add)
    {
        RequireAdmin();
        if (domains.Length == 0)
        {
            Console.Error.WriteLine($"Cu phap: WebGuard.exe {(add ? "add" : "remove")} <domain1> [domain2 ...]");
            return 1;
        }

        var config = WebGuardConfig.LoadOrCreate();
        int changed = 0;

        foreach (string raw in domains)
        {
            string norm = DomainMatcher.NormalizePattern(raw);
            if (string.IsNullOrEmpty(norm))
            {
                continue;
            }

            if (add)
            {
                if (!config.BlockedDomains.Contains(norm, StringComparer.OrdinalIgnoreCase))
                {
                    config.BlockedDomains.Add(norm);
                    changed++;
                }
            }
            else
            {
                changed += config.BlockedDomains.RemoveAll(d => d.Equals(norm, StringComparison.OrdinalIgnoreCase));
            }
        }

        config.Save();
        ServiceInstaller.TrySendReload();
        Console.WriteLine(add
            ? $"[OK] Da them {changed} ten mien. Tong danh sach chan: {config.BlockedDomains.Count}"
            : $"[OK] Da xoa {changed} ten mien. Tong danh sach chan: {config.BlockedDomains.Count}");
        return 0;
    }

    private static int SetMode(string[] args)
    {
        RequireAdmin();
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Cu phap: WebGuard.exe mode all | WebGuard.exe mode users <user1> [user2 ...]");
            return 1;
        }

        var config = WebGuardConfig.LoadOrCreate();
        string sub = args[0].ToLowerInvariant();
        if (sub == "all")
        {
            config.Mode = TargetMode.AllStandardUsers;
            config.AllowNonStandardTargets = false;
            config.Save();
            ServiceInstaller.TrySendReload();
            Console.WriteLine("[OK] Che do ap dung: Tat ca Standard User (Admin va Whitelist luon truy cap binh thuong).");
            return 0;
        }

        if (sub == "users")
        {
            bool allowAdmin = args.Any(a => a.Equals("--allow-admin", StringComparison.OrdinalIgnoreCase));
            var users = args.Skip(1)
                .Where(u => !string.IsNullOrWhiteSpace(u) && !u.Equals("--allow-admin", StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (users.Count == 0)
            {
                Console.Error.WriteLine("Hay chi dinh it nhat 1 ten tai khoan Windows. Vi du: WebGuard.exe mode users scan [--allow-admin]");
                return 1;
            }

            config.Mode = TargetMode.SpecificUsers;
            config.TargetUsers = users;
            config.AllowNonStandardTargets = allowAdmin;
            config.Save();
            ServiceInstaller.TrySendReload();
            Console.WriteLine($"[OK] Che do ap dung: Chi cac tai khoan cu the [{string.Join(", ", config.TargetUsers)}] (AllowAdminTargets={config.AllowNonStandardTargets}).");

            foreach (string warn in UserResolver.GetAdminTargetWarnings(config))
            {
                Console.WriteLine($"[WARN] {warn}");
            }

            return 0;
        }

        Console.Error.WriteLine("Che do khong hop le. Dung 'all' hoac 'users <user1> [user2 ...] [--allow-admin]'.");
        return 1;
    }

    private static async Task<int> RunTestUserCommandAsync(string[] args)
    {
        RequireAdmin();
        if (args.Length < 2)
        {
            Console.Error.WriteLine("Cu phap: WebGuard.exe test-user <username> <domain> [--password <mat_khau>]");
            Console.Error.WriteLine("Vi du  : WebGuard.exe test-user scan facebook.com");
            return 1;
        }

        string username = args[0];
        string domain = args[1];
        string? password = null;

        for (int i = 2; i < args.Length - 1; i++)
        {
            if (args[i].Equals("--password", StringComparison.OrdinalIgnoreCase) ||
                args[i].Equals("-p", StringComparison.OrdinalIgnoreCase))
            {
                password = args[i + 1];
                break;
            }
        }

        return await LiveAccountTester.RunTestUserAsync(username, domain, password);
    }

    private static int SetPrimaryAdmin(string[] args)
    {
        RequireAdmin();
        var config = WebGuardConfig.LoadOrCreate();
        if (args.Length == 0)
        {
            Console.WriteLine($"Primary Admin (Anti-Lockout): {(string.IsNullOrEmpty(config.PrimaryAdminUser) ? "(auto)" : config.PrimaryAdminUser)}");
            return 0;
        }

        config.PrimaryAdminUser = args[0].Trim();
        config.Save();
        ServiceInstaller.TrySendReload();
        Console.WriteLine($"[OK] Da dat tai khoan chinh duoc bao ve (Anti-Lockout): '{config.PrimaryAdminUser}'.");
        return 0;
    }

    private static int UnlockInstallers(string[] args)
    {
        RequireAdmin();
        int minutes = 15;
        if (args.Length > 0 && int.TryParse(args[0], out int m) && m >= 0)
        {
            minutes = m;
        }

        var config = WebGuardConfig.LoadOrCreate();
        config.UnlockInstallersUntilUtc = minutes > 0 ? DateTime.UtcNow.AddMinutes(minutes) : null;
        config.Save();
        ServiceInstaller.TrySendReload();
        Console.WriteLine(minutes > 0
            ? $"[OK] Da mo khoa chay bo cai dat tam thoi trong {minutes} phut (den {config.UnlockInstallersUntilUtc:HH:mm:ss} UTC)."
            : "[OK] Da khoa lai che do chan bo cai dat.");
        return 0;
    }

    private static int EmergencyUnlock()
    {
        RequireAdmin();
        int count = new DriveLocker(new BlockLogger()).EmergencyUnlockAll();
        var config = WebGuardConfig.LoadOrCreate();
        foreach (var p in config.Profiles)
        {
            p.LockedDrives.Clear();
        }
        config.Save();
        ServiceInstaller.TrySendReload();
        Console.WriteLine($"[OK] Da mo khoa khan cap toan bo o dia du lieu ({count} quy tac ACL da duoc go).");
        return 0;
    }

    private static int ExportCsv(string[] args)
    {
        RequireAdmin();
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Cu phap: WebGuard.exe export-csv <duong_dan.csv> [so_ngay_gan_nhat]");
            return 1;
        }

        string outPath = args[0];
        int days = 7;
        if (args.Length > 1 && int.TryParse(args[1], out int d) && d > 0)
        {
            days = d;
        }

        DateTime toDate = DateTime.Today;
        DateTime fromDate = toDate.AddDays(-(days - 1));
        int rows = CsvReportExporter.ExportRange(outPath, fromDate, toDate);
        Console.WriteLine($"[OK] Da xuat {rows} dong bao cao tu {fromDate:yyyy-MM-dd} den {toDate:yyyy-MM-dd} ra '{outPath}'.");
        return 0;
    }

    private static int HandlePasswordCommand(string[] args)
    {
        RequireAdmin();
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Cu phap: WebGuard.exe password set <mat_khau> | WebGuard.exe password clear");
            return 1;
        }

        var config = WebGuardConfig.LoadOrCreate();
        string sub = args[0].ToLowerInvariant();
        if (sub == "clear")
        {
            config.AdminPasswordHash = string.Empty;
            config.Save();
            Console.WriteLine("[OK] Da xoa mat khau quan tri ung dung.");
            return 0;
        }

        if (sub == "set" && args.Length >= 2)
        {
            config.AdminPasswordHash = PasswordProtection.HashPassword(args[1]);
            config.Save();
            Console.WriteLine("[OK] Da dat mat khau quan tri ung dung (PBKDF2-SHA256).");
            return 0;
        }

        Console.Error.WriteLine("Cu phap: WebGuard.exe password set <mat_khau> | WebGuard.exe password clear");
        return 1;
    }

    private static int ModifyWhitelist(string[] args)
    {
        RequireAdmin();
        if (args.Length < 2)
        {
            Console.Error.WriteLine("Cu phap: WebGuard.exe whitelist add|remove <username_or_sid>");
            return 1;
        }

        string action = args[0].ToLowerInvariant();
        string user = args[1].Trim();
        var config = WebGuardConfig.LoadOrCreate();

        if (action == "add")
        {
            if (!config.WhitelistedUsers.Contains(user, StringComparer.OrdinalIgnoreCase))
            {
                config.WhitelistedUsers.Add(user);
            }
            config.Save();
            ServiceInstaller.TrySendReload();
            Console.WriteLine($"[OK] Da them '{user}' vao Whitelist (mien chan).");
            return 0;
        }

        if (action is "remove" or "rm")
        {
            int removed = config.WhitelistedUsers.RemoveAll(u => u.Equals(user, StringComparison.OrdinalIgnoreCase));
            config.Save();
            ServiceInstaller.TrySendReload();
            Console.WriteLine($"[OK] Da xoa {removed} muc '{user}' khoi Whitelist.");
            return 0;
        }

        Console.Error.WriteLine("Cu phap: WebGuard.exe whitelist add|remove <username_or_sid>");
        return 1;
    }

    private static void ShowStatus()
    {
        Console.WriteLine($"Service Name  : {WebGuardPaths.ServiceName}");
        Console.WriteLine($"Service State : {ServiceInstaller.GetStatusText()}");
        Console.WriteLine($"Install Path  : {WebGuardPaths.InstalledExePath} (Exists={File.Exists(WebGuardPaths.InstalledExePath)})");
        Console.WriteLine($"Config Path   : {WebGuardPaths.ConfigPath}");

        if (SecurityAcl.IsAdministrator() && File.Exists(WebGuardPaths.ConfigPath))
        {
            var cfg = WebGuardConfig.LoadOrCreate(hardenAcl: false);
            var targets = UserResolver.ResolveTargetUsers(cfg);
            Console.WriteLine($"Protection    : {(cfg.Enabled ? "ENABLED" : "DISABLED")}");
            Console.WriteLine($"Mode          : {cfg.Mode}");
            Console.WriteLine($"Proxy Port    : 127.0.0.1:{cfg.ProxyPort}");
            Console.WriteLine($"Blocked Sites : {cfg.BlockedDomains.Count}");
            Console.WriteLine($"Active Targets: {(targets.Count == 0 ? "(none)" : string.Join(", ", targets.Values))}");
        }
    }

    private static void ShowConfig()
    {
        var cfg = WebGuardConfig.LoadOrCreate();
        var targets = UserResolver.ResolveTargetUsers(cfg);

        Console.WriteLine("=== WebGuard Configuration ===");
        Console.WriteLine($"Enabled          : {cfg.Enabled}");
        Console.WriteLine($"Mode             : {cfg.Mode}");
        Console.WriteLine($"AllowAdminTargets: {cfg.AllowNonStandardTargets}");
        Console.WriteLine($"PrimaryAdmin     : {(string.IsNullOrEmpty(cfg.PrimaryAdminUser) ? "(auto)" : cfg.PrimaryAdminUser)}");
        Console.WriteLine($"Proxy Port       : 127.0.0.1:{cfg.ProxyPort}");
        Console.WriteLine($"Target Users     : {(cfg.TargetUsers.Count == 0 ? "(auto all standard users)" : string.Join(", ", cfg.TargetUsers))}");
        Console.WriteLine($"Whitelisted Users: {(cfg.WhitelistedUsers.Count == 0 ? "(all Administrators)" : string.Join(", ", cfg.WhitelistedUsers))}");
        Console.WriteLine($"Blocked TCP Ports: {string.Join(", ", cfg.BlockedTcpPorts)}");
        Console.WriteLine($"Blocked UDP Ports: {string.Join(", ", cfg.BlockedUdpPorts)}");
        Console.WriteLine($"Effective Targets: {(targets.Count == 0 ? "(none)" : string.Join(", ", targets.Select(kv => $"{kv.Value} ({kv.Key})")))}");
        Console.WriteLine();
        Console.WriteLine($"Blocked Domains ({cfg.BlockedDomains.Count}) [exact + *.subdomain]:");
        foreach (string domain in cfg.BlockedDomains)
        {
            Console.WriteLine($"  - {domain}  (chan ca *.{domain})");
        }
    }

    private static void ShowUsers()
    {
        WebGuardConfig? cfg = null;
        if (SecurityAcl.IsAdministrator() && File.Exists(WebGuardPaths.ConfigPath))
        {
            try { cfg = WebGuardConfig.LoadOrCreate(hardenAcl: false); } catch { }
        }
        cfg ??= new WebGuardConfig();

        var targets = UserResolver.ResolveTargetUsers(cfg);
        var users = UserResolver.GetLocalUsers();

        Console.WriteLine($"{"Username",-20} {"Enabled",-8} {"Role",-14} {"WebGuard Action",-18} SID");
        Console.WriteLine(new string('-', 100));
        foreach (var u in users)
        {
            string role = u.IsAdmin ? "Administrator" : (u.IsBuiltInSystem ? "System" : "StandardUser");
            string action = targets.ContainsKey(u.Sid) ? "BLOCKED (Target)" : "BYPASS (Allowed)";
            Console.WriteLine($"{u.Username,-20} {u.Enabled,-8} {role,-14} {action,-18} {u.Sid}");
        }
    }

    private static void ShowLogs(int lines)
    {
        Console.WriteLine($"=== Last {lines} Blocked Requests ({WebGuardPaths.BlockLogPath}) ===");
        var blocked = BlockLogger.ReadTail(WebGuardPaths.BlockLogPath, lines);
        if (blocked.Count == 0)
        {
            Console.WriteLine("(Chua co log truy cap bi chan)");
        }
        else
        {
            foreach (string line in blocked)
            {
                Console.WriteLine(line);
            }
        }
    }

    private static void PrintHelp()
    {
        Console.WriteLine("WebGuard - Per-User Windows Website Blocker (WFP ALE_USER_ID + Local SNI Proxy)");
        Console.WriteLine();
        Console.WriteLine("Su dung (can chay bang quyen Administrator cho cac lenh quan tri):");
        Console.WriteLine("  WebGuard.exe install                     Cai dat Windows Service (LOCAL SYSTEM) & khoi chay");
        Console.WriteLine("  WebGuard.exe uninstall [--purge]         Go service & khoi phuc proxy (--purge de xoa config/log)");
        Console.WriteLine("  WebGuard.exe start | stop | restart      Dieu khien Windows Service");
        Console.WriteLine("  WebGuard.exe reload                      Tai lai cau hinh khong can khoi dong lai may");
        Console.WriteLine("  WebGuard.exe status                      Xem trang thai service va cau hinh tong quan");
        Console.WriteLine("  WebGuard.exe enable | disable            Bat / tam tat chan web nhanh");
        Console.WriteLine("  WebGuard.exe add <domain1> [domain2...]  Them ten mien vao danh sach chan (gom ca *.subdomain)");
        Console.WriteLine("  WebGuard.exe remove <domain1> [...]      Xoa ten mien khoi danh sach chan");
        Console.WriteLine("  WebGuard.exe list                        Xem chi tiet danh sach chan & cau hinh");
        Console.WriteLine("  WebGuard.exe mode all                    Ap dung cho tat ca Standard User");
        Console.WriteLine("  WebGuard.exe mode users <u1> [--allow-admin] Chan user chi dinh (them --allow-admin de chan ca Admin phu/Guest)");
        Console.WriteLine("  WebGuard.exe primary-admin [user]        Xem/dat tai khoan chinh duoc bao ve Anti-Lockout");
        Console.WriteLine("  WebGuard.exe whitelist add|remove <user> Mien chan cho mot tai khoan cu the");
        Console.WriteLine("  WebGuard.exe users                       Liet ke tai khoan Windows, SID, quyen Admin & trang thai chan");
        Console.WriteLine("  WebGuard.exe logs [so_dong]              Xem log cac yeu cau truy cap bi chan");
        Console.WriteLine("  WebGuard.exe unlock-installers [phut]    Mo khoa chay bo cai dat tam thoi (mac dinh 15 phut, 0 de khoa lai)");
        Console.WriteLine("  WebGuard.exe emergency-unlock            Mo khoa khan cap toan bo o dia du lieu da khoa");
        Console.WriteLine("  WebGuard.exe export-csv <file> [ngay]    Xuat bao cao thong ke su dung ra CSV");
        Console.WriteLine("  WebGuard.exe password set <pw> | clear   Dat/xoa mat khau quan tri ung dung");
        Console.WriteLine("  WebGuard.exe test-user <user> <domain>   Kiem thu chan thuc te tren bat ky tai khoan nao (WFP+Proxy+Log)");
        Console.WriteLine("  WebGuard.exe selftest                    Chay kiem thu tu dong WFP + Proxy + SNI + SID");
        Console.WriteLine();
        Console.WriteLine("Ho tro & Donate:");
        Console.WriteLine("  Lien he Zalo : 0976560732 (https://zalo.me/0976560732)");
        Console.WriteLine("  Donate       : MB Bank - LE XUAN TIEN - STK: 366936666888 (Xem ma VietQR trong WebGuardManager.exe)");
    }
}

