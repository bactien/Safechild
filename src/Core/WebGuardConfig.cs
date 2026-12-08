using System.Text.Json;
using System.Text.Json.Serialization;

namespace WebGuard.Core;

public static class TargetMode
{
    public const string AllStandardUsers = "AllStandardUsers";
    public const string SpecificUsers = "SpecificUsers";
}

public static class AppGroup
{
    public const string Study = "Study";
    public const string Game = "Game";
    public const string Creative = "Creative";
    public const string Other = "Other";
}

public static class AppExpireAction
{
    public const string Warn = "Warn";
    public const string Kill = "Kill";
    public const string CountdownKill = "CountdownKill";
    public const string BlockNetwork = "BlockNetwork";
}

public sealed class AppRule
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = string.Empty;
    public string Group { get; set; } = AppGroup.Other;
    public List<string> MatchExeNames { get; set; } = new();
    public List<string> MatchOriginalFilenames { get; set; } = new();
    public int DailyLimitMinutes { get; set; } = 0; // 0 = unlimited unless Locked=true
    public string ActionOnExpire { get; set; } = AppExpireAction.CountdownKill;
    public bool Locked { get; set; } = false;
}

public sealed class DayScheduleRule
{
    public DayOfWeek Day { get; set; }
    public int DailyMaxMinutes { get; set; } = 0; // 0 = unlimited
    public List<string> AllowedWindows { get; set; } = new(); // e.g. "07:00-21:30"
}

public sealed class SpecialScheduleRule
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = string.Empty;
    public string StartDate { get; set; } = DateTime.Today.ToString("yyyy-MM-dd");
    public string EndDate { get; set; } = DateTime.Today.ToString("yyyy-MM-dd");
    public int Priority { get; set; } = 10;
    public int DailyMaxMinutes { get; set; } = 0;
    public List<string> AllowedWindows { get; set; } = new();
    public bool Enabled { get; set; } = true;
}

public sealed class ProfileSchedule
{
    public bool Enabled { get; set; } = false;
    public List<DayScheduleRule> Weekly { get; set; } = CreateDefaultWeekly();
    public List<SpecialScheduleRule> Special { get; set; } = new();

    public static List<DayScheduleRule> CreateDefaultWeekly()
    {
        return Enum.GetValues<DayOfWeek>()
            .Select(d => new DayScheduleRule
            {
                Day = d,
                DailyMaxMinutes = 0,
                AllowedWindows = new List<string>()
            })
            .ToList();
    }
}

public sealed class ChildProfile
{
    public string ProfileId { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string DisplayName { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string TargetSid { get; set; } = string.Empty;
    public string AgePreset { get; set; } = "Custom";
    public bool Enabled { get; set; } = true;
    public bool IncludeGlobalDomains { get; set; } = true;
    public List<string> BlockedDomains { get; set; } = new();
    public List<string> AllowedDomains { get; set; } = new();
    public List<string> CategoryPresets { get; set; } = new() { DomainCategoryPresets.AntiDoH, DomainCategoryPresets.AntiVpn };
    public bool BlockNewInstallers { get; set; } = false;
    public List<string> LockedDrives { get; set; } = new();
    public List<AppRule> AppRules { get; set; } = new();
    public ProfileSchedule Schedule { get; set; } = new();
}

/// <summary>
/// Persistent configuration stored in C:\ProgramData\WebGuard\config.json.
/// Backward-compatible with v1.0 configs while supporting Safechild multi-profile,
/// VPN/DoH presets, app password, 15-min installer unlock, app limits, and schedules.
/// </summary>
public sealed class WebGuardConfig
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never
    };

    public bool Enabled { get; set; } = true;
    public int ProxyPort { get; set; } = 18443;
    public string Mode { get; set; } = TargetMode.AllStandardUsers;
    public bool AllowNonStandardTargets { get; set; } = false;
    public string PrimaryAdminUser { get; set; } = string.Empty;
    public string AdminPasswordHash { get; set; } = string.Empty;
    public bool PasswordOnboardingDismissed { get; set; } = false;
    public DateTime? UnlockInstallersUntilUtc { get; set; }
    public bool BlockVpnPorts { get; set; } = true;
    public bool LockBrowserExtensions { get; set; } = false;
    public List<string> TargetUsers { get; set; } = new();
    public List<string> WhitelistedUsers { get; set; } = new();
    public List<string> BlockedDomains { get; set; } = new() { "facebook.com", "tiktok.com" };
    public List<string> GlobalCategoryPresets { get; set; } = new() { DomainCategoryPresets.AntiDoH, DomainCategoryPresets.AntiVpn };
    public List<ushort> BlockedTcpPorts { get; set; } = new() { 80, 443, 8080, 8443, 853 };
    public List<ushort> BlockedUdpPorts { get; set; } = new() { 443, 853 };
    public List<ushort> BlockedVpnTcpPorts { get; set; } = new() { 1723 };
    public List<ushort> BlockedVpnUdpPorts { get; set; } = new() { 500, 1194, 1701, 4500, 51820 };
    public int MaxLogSizeKb { get; set; } = 2048;
    public List<ChildProfile> Profiles { get; set; } = new();

    public bool IsInstallerUnlockActive =>
        UnlockInstallersUntilUtc.HasValue && UnlockInstallersUntilUtc.Value > DateTime.UtcNow;

    public static WebGuardConfig LoadOrCreate(string? configPath = null, bool hardenAcl = true)
    {
        string path = configPath ?? WebGuardPaths.ConfigPath;
        string dir = Path.GetDirectoryName(path)!;

        if (hardenAcl)
        {
            SecurityAcl.HardenDataDirectory(dir);
            SecurityAcl.HardenDataDirectory(WebGuardPaths.LogDir);
            SecurityAcl.HardenDataDirectory(WebGuardPaths.UsageDir);
        }
        else
        {
            Directory.CreateDirectory(dir);
        }

        if (!File.Exists(path))
        {
            var defaultConfig = new WebGuardConfig();
            defaultConfig.Normalize();
            defaultConfig.Save(path, hardenAcl);
            return defaultConfig;
        }

        string json = File.ReadAllText(path);
        var loaded = JsonSerializer.Deserialize<WebGuardConfig>(json, JsonOptions) ?? new WebGuardConfig();
        loaded.Normalize();
        return loaded;
    }

    public void Save(string? configPath = null, bool hardenAcl = true)
    {
        EnsurePrimaryAdminRecorded();
        Normalize();
        string path = configPath ?? WebGuardPaths.ConfigPath;
        string dir = Path.GetDirectoryName(path)!;

        if (hardenAcl)
        {
            SecurityAcl.HardenDataDirectory(dir);
        }
        else
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = path + ".tmp";
        string json = JsonSerializer.Serialize(this, JsonOptions);
        File.WriteAllText(tempPath, json);
        File.Move(tempPath, path, overwrite: true);
    }

    public ChildProfile? FindProfileForSid(string sid, string? username = null)
    {
        return Profiles.FirstOrDefault(p =>
            p.Enabled &&
            ((!string.IsNullOrEmpty(p.TargetSid) && p.TargetSid.Equals(sid, StringComparison.OrdinalIgnoreCase)) ||
             (!string.IsNullOrEmpty(username) && !string.IsNullOrEmpty(p.Username) && p.Username.Equals(username, StringComparison.OrdinalIgnoreCase))));
    }

    public (IReadOnlyCollection<string> Blocked, IReadOnlyCollection<string> Allowed) ResolveDomainsForSid(string sid, string? username = null)
    {
        var blocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var profile = FindProfileForSid(sid, username);
        if (profile == null || profile.IncludeGlobalDomains)
        {
            foreach (string d in BlockedDomains) blocked.Add(d);
            foreach (string d in DomainCategoryPresets.ExpandPresets(GlobalCategoryPresets)) blocked.Add(d);
        }

        if (profile != null)
        {
            foreach (string d in profile.BlockedDomains) blocked.Add(d);
            foreach (string d in DomainCategoryPresets.ExpandPresets(profile.CategoryPresets)) blocked.Add(d);
            foreach (string d in profile.AllowedDomains) allowed.Add(d);
        }

        return (blocked, allowed);
    }

    public IReadOnlyCollection<string> GetEffectiveGlobalBlockedDomains()
    {
        var set = new HashSet<string>(BlockedDomains, StringComparer.OrdinalIgnoreCase);
        foreach (string d in DomainCategoryPresets.ExpandPresets(GlobalCategoryPresets))
        {
            set.Add(d);
        }
        return set;
    }

    public void Normalize()
    {
        if (ProxyPort is < 1024 or > 65535)
        {
            ProxyPort = 18443;
        }

        if (MaxLogSizeKb < 64)
        {
            MaxLogSizeKb = 2048;
        }

        Mode = string.Equals(Mode, TargetMode.SpecificUsers, StringComparison.OrdinalIgnoreCase)
            ? TargetMode.SpecificUsers
            : TargetMode.AllStandardUsers;

        PrimaryAdminUser = (PrimaryAdminUser ?? string.Empty).Trim();
        AdminPasswordHash = (AdminPasswordHash ?? string.Empty).Trim();

        BlockedDomains = NormalizeDomainList(BlockedDomains);
        GlobalCategoryPresets = GlobalCategoryPresets
            .Select(p => p.Trim())
            .Where(p => !string.IsNullOrEmpty(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        TargetUsers = TargetUsers
            .Select(u => u.Trim())
            .Where(u => !string.IsNullOrEmpty(u))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        WhitelistedUsers = WhitelistedUsers
            .Select(u => u.Trim())
            .Where(u => !string.IsNullOrEmpty(u))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        BlockedTcpPorts = BlockedTcpPorts.Where(p => p > 0).Distinct().OrderBy(p => p).ToList();
        BlockedUdpPorts = BlockedUdpPorts.Where(p => p > 0).Distinct().OrderBy(p => p).ToList();
        BlockedVpnTcpPorts = BlockedVpnTcpPorts.Where(p => p > 0).Distinct().OrderBy(p => p).ToList();
        BlockedVpnUdpPorts = BlockedVpnUdpPorts.Where(p => p > 0).Distinct().OrderBy(p => p).ToList();

        Profiles ??= new List<ChildProfile>();
        foreach (var profile in Profiles)
        {
            profile.DisplayName = string.IsNullOrWhiteSpace(profile.DisplayName) ? profile.Username : profile.DisplayName.Trim();
            profile.Username = (profile.Username ?? string.Empty).Trim();
            profile.TargetSid = (profile.TargetSid ?? string.Empty).Trim();
            profile.BlockedDomains = NormalizeDomainList(profile.BlockedDomains);
            profile.AllowedDomains = NormalizeDomainList(profile.AllowedDomains);
            profile.CategoryPresets = profile.CategoryPresets
                .Select(p => p.Trim())
                .Where(p => !string.IsNullOrEmpty(p))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            profile.LockedDrives = profile.LockedDrives
                .Select(d => d.Trim().ToUpperInvariant())
                .Where(d => d.Length >= 2 && char.IsLetter(d[0]) && d[1] == ':' && d[0] != 'C')
                .Select(d => $"{d[0]}:\\")
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            profile.Schedule ??= new ProfileSchedule();
            if (profile.Schedule.Weekly == null || profile.Schedule.Weekly.Count != 7)
            {
                profile.Schedule.Weekly = ProfileSchedule.CreateDefaultWeekly();
            }
            profile.Schedule.Special ??= new List<SpecialScheduleRule>();
            profile.AppRules ??= new List<AppRule>();
        }
    }

    private static List<string> NormalizeDomainList(IEnumerable<string> input)
    {
        return input
            .Select(DomainMatcher.NormalizePattern)
            .Where(d => !string.IsNullOrEmpty(d))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private void EnsurePrimaryAdminRecorded()
    {
        if (!string.IsNullOrWhiteSpace(PrimaryAdminUser))
        {
            return;
        }

        try
        {
            using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
            string? sid = id.User?.Value;
            if (!string.IsNullOrEmpty(sid) && !sid.Equals("S-1-5-18", StringComparison.OrdinalIgnoreCase))
            {
                string name = id.Name;
                int slash = name.IndexOf('\\');
                PrimaryAdminUser = slash >= 0 ? name[(slash + 1)..] : name;
            }
        }
        catch
        {
            // Ignore identity lookup failures
        }
    }
}
