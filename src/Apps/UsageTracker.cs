using System.Globalization;
using System.Text.Json;
using WebGuard.Core;

namespace WebGuard.Apps;

public sealed class DailyProfileUsage
{
    public string Sid { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public int TotalPcSeconds { get; set; }
    public Dictionary<string, int> CategorySeconds { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, int> AppSeconds { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public int WebBlockedCount { get; set; }
    public int AppBlockedCount { get; set; }
    public int InstallerBlockedCount { get; set; }
}

public sealed class UsageEventEntry
{
    public string Timestamp { get; set; } = string.Empty;
    public string Sid { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string EventType { get; set; } = string.Empty;
    public string Target { get; set; } = string.Empty;
    public string Detail { get; set; } = string.Empty;
}

public sealed class DailyUsageReport
{
    public string Date { get; set; } = DateTime.Today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    public Dictionary<string, DailyProfileUsage> Profiles { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<UsageEventEntry> Events { get; set; } = new();
}

/// <summary>
/// Persists daily per-SID computer/app usage statistics and security events under C:\ProgramData\WebGuard\usage\.
/// </summary>
public sealed class UsageTracker
{
    private const int MaxEventsPerDay = 2000;
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly object _sync = new();
    private readonly string _usageDir;
    private DailyUsageReport _todayReport;
    private DateTime _lastFlushUtc = DateTime.MinValue;
    private bool _dirty;

    public UsageTracker(string? usageDir = null)
    {
        _usageDir = usageDir ?? WebGuardPaths.UsageDir;
        Directory.CreateDirectory(_usageDir);
        _todayReport = LoadOrCreateDay(DateTime.Today);
    }

    public void RecordActivityTick(string sid, string username, int deltaSeconds, string? appKey, string? group)
    {
        if (string.IsNullOrEmpty(sid) || deltaSeconds <= 0)
        {
            return;
        }

        lock (_sync)
        {
            EnsureCurrentDay();
            var profile = GetOrCreateProfile(sid, username);
            profile.TotalPcSeconds += deltaSeconds;

            if (!string.IsNullOrEmpty(appKey))
            {
                profile.AppSeconds.TryGetValue(appKey, out int curApp);
                profile.AppSeconds[appKey] = curApp + deltaSeconds;
            }

            if (!string.IsNullOrEmpty(group))
            {
                profile.CategorySeconds.TryGetValue(group, out int curCat);
                profile.CategorySeconds[group] = curCat + deltaSeconds;
            }

            _dirty = true;
            FlushIfIntervalElapsed();
        }
    }

    public void RecordEvent(string sid, string username, string eventType, string target, string detail)
    {
        lock (_sync)
        {
            EnsureCurrentDay();
            if (!string.IsNullOrEmpty(sid))
            {
                var profile = GetOrCreateProfile(sid, username);
                switch (eventType)
                {
                    case "WebBlocked":
                        profile.WebBlockedCount++;
                        break;
                    case "AppKilled":
                    case "AppLocked":
                        profile.AppBlockedCount++;
                        break;
                    case "InstallerBlocked":
                        profile.InstallerBlockedCount++;
                        break;
                }
            }

            if (_todayReport.Events.Count >= MaxEventsPerDay)
            {
                _todayReport.Events.RemoveAt(0);
            }

            _todayReport.Events.Add(new UsageEventEntry
            {
                Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                Sid = sid,
                Username = username,
                EventType = eventType,
                Target = target,
                Detail = detail
            });

            _dirty = true;
            FlushIfIntervalElapsed();
        }
    }

    public int GetUsedPcMinutesToday(string sid)
    {
        lock (_sync)
        {
            EnsureCurrentDay();
            return _todayReport.Profiles.TryGetValue(sid, out var p) ? p.TotalPcSeconds / 60 : 0;
        }
    }

    public int GetUsedAppMinutesToday(string sid, string appKey)
    {
        lock (_sync)
        {
            EnsureCurrentDay();
            if (_todayReport.Profiles.TryGetValue(sid, out var p) &&
                p.AppSeconds.TryGetValue(appKey, out int secs))
            {
                return secs / 60;
            }
            return 0;
        }
    }

    public DailyUsageReport GetTodaySnapshot()
    {
        lock (_sync)
        {
            EnsureCurrentDay();
            string json = JsonSerializer.Serialize(_todayReport);
            return JsonSerializer.Deserialize<DailyUsageReport>(json) ?? new DailyUsageReport();
        }
    }

    public void Flush(bool force = true)
    {
        lock (_sync)
        {
            if (!_dirty && !force)
            {
                return;
            }

            try
            {
                Directory.CreateDirectory(_usageDir);
                string path = GetDayFilePath(_todayReport.Date);
                string tmp = path + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(_todayReport, JsonOptions));
                File.Move(tmp, path, overwrite: true);
                _dirty = false;
                _lastFlushUtc = DateTime.UtcNow;
            }
            catch
            {
                // Avoid disrupting enforcement loop on transient file lock
            }
        }
    }

    public static IReadOnlyList<DailyUsageReport> LoadRange(DateTime fromDate, DateTime toDate, string? usageDir = null)
    {
        string dir = usageDir ?? WebGuardPaths.UsageDir;
        var list = new List<DailyUsageReport>();
        if (!Directory.Exists(dir))
        {
            return list;
        }

        for (DateTime d = fromDate.Date; d <= toDate.Date; d = d.AddDays(1))
        {
            string path = Path.Combine(dir, $"{d:yyyy-MM-dd}.json");
            if (!File.Exists(path))
            {
                continue;
            }

            try
            {
                string json = File.ReadAllText(path);
                var rep = JsonSerializer.Deserialize<DailyUsageReport>(json);
                if (rep != null)
                {
                    list.Add(rep);
                }
            }
            catch
            {
                // Skip corrupted historical file
            }
        }

        return list;
    }

    public void PruneOldFiles(int keepDays = 30)
    {
        try
        {
            if (!Directory.Exists(_usageDir)) return;
            DateTime cutoff = DateTime.Today.AddDays(-Math.Max(1, keepDays));
            foreach (string file in Directory.GetFiles(_usageDir, "*.json"))
            {
                string name = Path.GetFileNameWithoutExtension(file);
                if (DateTime.TryParseExact(name, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime dt) &&
                    dt < cutoff)
                {
                    File.Delete(file);
                }
            }
        }
        catch
        {
            // Ignore cleanup failure
        }
    }

    private void EnsureCurrentDay()
    {
        string today = DateTime.Today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        if (!string.Equals(_todayReport.Date, today, StringComparison.Ordinal))
        {
            Flush(force: true);
            _todayReport = LoadOrCreateDay(DateTime.Today);
            PruneOldFiles();
        }
    }

    private DailyProfileUsage GetOrCreateProfile(string sid, string username)
    {
        if (!_todayReport.Profiles.TryGetValue(sid, out var profile))
        {
            profile = new DailyProfileUsage { Sid = sid, Username = username };
            _todayReport.Profiles[sid] = profile;
        }
        else if (!string.IsNullOrWhiteSpace(username))
        {
            profile.Username = username;
        }
        return profile;
    }

    private DailyUsageReport LoadOrCreateDay(DateTime date)
    {
        string dateStr = date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        string path = GetDayFilePath(dateStr);
        if (File.Exists(path))
        {
            try
            {
                var loaded = JsonSerializer.Deserialize<DailyUsageReport>(File.ReadAllText(path));
                if (loaded != null)
                {
                    loaded.Date = dateStr;
                    return loaded;
                }
            }
            catch
            {
                // Fall back to fresh report
            }
        }

        return new DailyUsageReport { Date = dateStr };
    }

    private string GetDayFilePath(string dateStr) => Path.Combine(_usageDir, $"{dateStr}.json");

    private void FlushIfIntervalElapsed()
    {
        if ((DateTime.UtcNow - _lastFlushUtc).TotalSeconds >= 15)
        {
            Flush(force: true);
        }
    }
}

