using System.Collections.Concurrent;
using System.Diagnostics;
using WebGuard.Core;
using WebGuard.SystemInfo;

namespace WebGuard.Apps;

public sealed record TrayWarningNotification(string Sid, string Title, string Message);

/// <summary>
/// Enforces per-SID .exe application limits, locked apps, and daily/weekly/holiday schedules.
/// Matches both executable filename and PE OriginalFilename to prevent shortcut/exe renaming bypasses.
/// </summary>
public sealed class AppMonitorService
{
    private readonly BlockLogger _logger;
    private readonly UsageTracker _usage;
    private readonly ConcurrentDictionary<string, DateTime> _countdownDeadlines = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _lastWarnSent = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, TrayWarningNotification> _pendingNotifications = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, (string AppKey, string Group, DateTime UpdatedUtc)> _foregroundHints = new(StringComparer.OrdinalIgnoreCase);

    public AppMonitorService(BlockLogger logger, UsageTracker usage)
    {
        _logger = logger;
        _usage = usage;
    }

    public void ReportForegroundHeartbeat(string sid, string username, string? exePath, int idleSeconds, WebGuardConfig config)
    {
        if (string.IsNullOrEmpty(sid) || idleSeconds > 180)
        {
            return;
        }

        var profile = config.FindProfileForSid(sid, username);
        string? exeName = !string.IsNullOrEmpty(exePath) ? Path.GetFileName(exePath) : null;
        string? origName = !string.IsNullOrEmpty(exePath) ? TryGetOriginalFilename(exePath) : null;
        var rule = profile != null && !string.IsNullOrEmpty(exeName)
            ? MatchAppRule(profile, exeName, origName)
            : null;

        string appKey = rule?.Name ?? (exeName ?? "system");
        string group = rule?.Group ?? AppGroup.Other;
        _foregroundHints[sid] = (appKey, group, DateTime.UtcNow);
    }

    public TrayWarningNotification? DequeueNotification(string sid)
    {
        return _pendingNotifications.TryRemove(sid, out var note) ? note : null;
    }

    /// <summary>
    /// Scans running processes, updates usage counters, enforces schedule/app rules,
    /// and returns per-SID executable paths that should be network-blocked via WFP ALE_APP_ID.
    /// </summary>
    public IReadOnlyDictionary<string, IReadOnlyCollection<string>> EnforceTick(
        WebGuardConfig config,
        IReadOnlyDictionary<string, string> activeTargets,
        int elapsedSeconds)
    {
        var networkBlockedBySid = new Dictionary<string, IReadOnlyCollection<string>>(StringComparer.OrdinalIgnoreCase);
        if (!config.Enabled || activeTargets.Count == 0)
        {
            return networkBlockedBySid;
        }

        // Update PC usage ticks (prefer active Tray foreground hint; fallback to active session presence)
        var nowLocal = DateTime.Now;
        var profileCache = new Dictionary<string, (ChildProfile? Profile, ScheduleEvaluation Eval)>(StringComparer.OrdinalIgnoreCase);

        foreach (var kv in activeTargets)
        {
            string sid = kv.Key;
            string username = kv.Value;
            var profile = config.FindProfileForSid(sid, username);

            if (_foregroundHints.TryGetValue(sid, out var hint) && (DateTime.UtcNow - hint.UpdatedUtc).TotalSeconds <= 8)
            {
                _usage.RecordActivityTick(sid, username, elapsedSeconds, hint.AppKey, hint.Group);
            }

            int usedPcMin = _usage.GetUsedPcMinutesToday(sid);
            var eval = ScheduleEvaluator.Evaluate(profile, nowLocal, usedPcMin);
            profileCache[sid] = (profile, eval);

            if (eval.ScheduleEnabled && eval.RemainingMinutes is 5 or 1)
            {
                QueueWarnOncePerMinute(sid, "Sắp hết giờ sử dụng máy",
                    $"Tài khoản {username} chỉ còn {eval.RemainingMinutes} phút theo '{eval.ActiveScheduleName}'.");
            }
        }

        // Scan processes once per tick
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                if (proc.Id <= 4) continue;
                if (!TcpConnectionOwner.TryGetProcessUser((uint)proc.Id, out string sid, out string username)) continue;
                if (!activeTargets.ContainsKey(sid)) continue;
                if (!profileCache.TryGetValue(sid, out var ctx) || ctx.Profile == null) continue;

                string? imagePath = InstallerBlocker.TryGetProcessImagePath((uint)proc.Id);
                if (string.IsNullOrEmpty(imagePath)) continue;

                string exeName = Path.GetFileName(imagePath);
                if (IsEssentialSystemProcess(exeName)) continue;

                string? origName = TryGetOriginalFilename(imagePath);
                var rule = MatchAppRule(ctx.Profile, exeName, origName);

                // If no tray heartbeat active, still credit tracked app runtime when open
                if (rule != null &&
                    (!_foregroundHints.TryGetValue(sid, out var h) || (DateTime.UtcNow - h.UpdatedUtc).TotalSeconds > 8))
                {
                    _usage.RecordActivityTick(sid, username, elapsedSeconds, rule.Name, rule.Group);
                }

                // 1. Schedule check blocks non-Study apps when outside allowed window or daily limit reached
                bool scheduleBlocked = ctx.Eval.ScheduleEnabled &&
                                       (!ctx.Eval.IsWithinAllowedWindow || ctx.Eval.IsDailyLimitReached) &&
                                       (rule == null || !string.Equals(rule.Group, AppGroup.Study, StringComparison.OrdinalIgnoreCase));

                if (scheduleBlocked && rule != null)
                {
                    EnforceKillOrNetwork(proc, sid, username, rule.Name, imagePath, AppExpireAction.Kill,
                        $"Ngoài khung giờ hoặc hết thời gian ngày ({ctx.Eval.ActiveScheduleName})", networkBlockedBySid);
                    continue;
                }

                if (rule == null) continue;

                // 2. Hard-locked app
                if (rule.Locked)
                {
                    EnforceKillOrNetwork(proc, sid, username, rule.Name, imagePath,
                        rule.ActionOnExpire == AppExpireAction.BlockNetwork ? AppExpireAction.BlockNetwork : AppExpireAction.Kill,
                        "Ứng dụng bị khóa bởi phụ huynh", networkBlockedBySid);
                    continue;
                }

                // 3. Per-app daily limit
                if (rule.DailyLimitMinutes > 0)
                {
                    int usedAppMin = _usage.GetUsedAppMinutesToday(sid, rule.Name);
                    int rem = rule.DailyLimitMinutes - usedAppMin;

                    if (rem is 5 or 1)
                    {
                        QueueWarnOncePerMinute($"{sid}:{rule.Id}", $"Sắp hết giờ: {rule.Name}",
                            $"Bạn còn {rem} phút dùng {rule.Name} hôm nay.");
                    }

                    if (rem <= 0)
                    {
                        EnforceKillOrNetwork(proc, sid, username, rule.Name, imagePath, rule.ActionOnExpire,
                            $"Đã dùng hết {rule.DailyLimitMinutes} phút/ngày", networkBlockedBySid);
                    }
                }
            }
            catch
            {
                // Ignore exited/protected processes
            }
            finally
            {
                proc.Dispose();
            }
        }

        return networkBlockedBySid;
    }

    public static AppRule? MatchAppRule(ChildProfile profile, string exeName, string? originalFilename)
    {
        foreach (var rule in profile.AppRules)
        {
            if (rule.MatchExeNames.Any(m => m.Equals(exeName, StringComparison.OrdinalIgnoreCase)))
            {
                return rule;
            }

            if (!string.IsNullOrEmpty(originalFilename) &&
                rule.MatchOriginalFilenames.Any(m => m.Equals(originalFilename, StringComparison.OrdinalIgnoreCase)))
            {
                return rule;
            }
        }
        return null;
    }

    private void EnforceKillOrNetwork(
        Process proc,
        string sid,
        string username,
        string appName,
        string imagePath,
        string action,
        string reason,
        Dictionary<string, IReadOnlyCollection<string>> networkBlockedBySid)
    {
        if (string.Equals(action, AppExpireAction.Warn, StringComparison.OrdinalIgnoreCase))
        {
            QueueWarnOncePerMinute($"{sid}:{appName}:warn", $"Cảnh báo thời gian: {appName}", reason);
            return;
        }

        if (string.Equals(action, AppExpireAction.BlockNetwork, StringComparison.OrdinalIgnoreCase))
        {
            if (!networkBlockedBySid.TryGetValue(sid, out var existing))
            {
                existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                networkBlockedBySid[sid] = existing;
            }
            ((HashSet<string>)existing).Add(imagePath);
            return;
        }

        if (string.Equals(action, AppExpireAction.CountdownKill, StringComparison.OrdinalIgnoreCase))
        {
            string key = $"{sid}:{appName}";
            DateTime deadline = _countdownDeadlines.GetOrAdd(key, _ =>
            {
                _pendingNotifications[sid] = new TrayWarningNotification(sid, $"Sắp đóng {appName}", $"{reason}. Ứng dụng sẽ tự đóng sau 30 giây!");
                _usage.RecordEvent(sid, username, "TimeWarned", appName, reason);
                return DateTime.UtcNow.AddSeconds(30);
            });

            if (DateTime.UtcNow < deadline)
            {
                return;
            }
            _countdownDeadlines.TryRemove(key, out _);
        }

        proc.Kill(entireProcessTree: true);
        _logger.LogBlocked(username, sid, "APP", $"{appName} ({reason})");
        _usage.RecordEvent(sid, username, "AppKilled", appName, reason);
        _pendingNotifications[sid] = new TrayWarningNotification(sid, $"Đã đóng {appName}", reason);
    }

    private void QueueWarnOncePerMinute(string key, string title, string message)
    {
        if (_lastWarnSent.TryGetValue(key, out DateTime last) && (DateTime.UtcNow - last).TotalSeconds < 60)
        {
            return;
        }
        _lastWarnSent[key] = DateTime.UtcNow;
        string sid = key.Split(':')[0];
        _pendingNotifications[sid] = new TrayWarningNotification(sid, title, message);
    }

    private static string? TryGetOriginalFilename(string exePath)
    {
        try
        {
            return FileVersionInfo.GetVersionInfo(exePath).OriginalFilename;
        }
        catch
        {
            return null;
        }
    }

    private static bool IsEssentialSystemProcess(string exeName)
    {
        string lower = exeName.ToLowerInvariant();
        return lower is "explorer.exe" or "svchost.exe" or "dwm.exe" or "csrss.exe" or
               "taskhostw.exe" or "sihost.exe" or "ctfmon.exe" or "webguard.exe" or "webguardmanager.exe";
    }
}

