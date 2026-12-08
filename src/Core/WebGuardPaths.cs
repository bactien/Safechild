namespace WebGuard.Core;

/// <summary>
/// Centralized file system and Windows Service paths used by Safechild (WebGuard).
/// </summary>
public static class WebGuardPaths
{
    public const string ServiceName = "WebGuardService";
    public const string ServiceDisplayName = "WebGuard Per-User Web Blocker";
    public const string ServiceDescription = "Safechild / WebGuard: Per-SID website, VPN/DoH, app & schedule protection for Windows.";
    public const string TrayPipeName = "SafechildTrayPipe";
    public const string TrayRunValueName = "SafechildTray";

    public static string InstallDir => @"C:\Program Files\WebGuard";
    public static string InstalledExePath => Path.Combine(InstallDir, "WebGuard.exe");
    public static string InstalledGuiExePath => Path.Combine(InstallDir, "WebGuardManager.exe");

    public static string DataDir => @"C:\ProgramData\WebGuard";
    public static string ConfigPath => Path.Combine(DataDir, "config.json");
    public static string ProxyBackupPath => Path.Combine(DataDir, "proxy_backup.json");
    public static string LockedDrivesPath => Path.Combine(DataDir, "locked_drives.json");

    public static string UsageDir => Path.Combine(DataDir, "usage");
    public static string LogDir => Path.Combine(DataDir, "logs");
    public static string BlockLogPath => Path.Combine(LogDir, "blocked.log");
    public static string ServiceLogPath => Path.Combine(LogDir, "service.log");
}
