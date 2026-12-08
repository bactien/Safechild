using System.Globalization;
using WebGuard.Core;

namespace WebGuard.Apps;

public sealed record ScheduleEvaluation(
    bool ScheduleEnabled,
    bool IsWithinAllowedWindow,
    bool IsDailyLimitReached,
    int DailyMaxMinutes,
    int RemainingMinutes,
    string ActiveScheduleName,
    bool IsSpecialOverride);

/// <summary>
/// Evaluates weekly schedules (Mon-Sun) and higher-priority special schedules (holidays, exams, summer break).
/// </summary>
public static class ScheduleEvaluator
{
    public static ScheduleEvaluation Evaluate(ChildProfile? profile, DateTime localNow, int usedPcMinutesToday)
    {
        if (profile == null || !profile.Schedule.Enabled)
        {
            return new ScheduleEvaluation(
                ScheduleEnabled: false,
                IsWithinAllowedWindow: true,
                IsDailyLimitReached: false,
                DailyMaxMinutes: 0,
                RemainingMinutes: int.MaxValue,
                ActiveScheduleName: "Không giới hạn",
                IsSpecialOverride: false);
        }

        string todayStr = localNow.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

        // 1. Check Special Schedules first (highest Priority wins)
        var activeSpecial = profile.Schedule.Special
            .Where(s => s.Enabled &&
                        string.CompareOrdinal(todayStr, s.StartDate) >= 0 &&
                        string.CompareOrdinal(todayStr, s.EndDate) <= 0)
            .OrderByDescending(s => s.Priority)
            .FirstOrDefault();

        int maxMinutes;
        IReadOnlyList<string> windows;
        string scheduleName;
        bool isSpecial;

        if (activeSpecial != null)
        {
            maxMinutes = activeSpecial.DailyMaxMinutes;
            windows = activeSpecial.AllowedWindows;
            scheduleName = $"Lịch đặc biệt: {activeSpecial.Name}";
            isSpecial = true;
        }
        else
        {
            var dayRule = profile.Schedule.Weekly.FirstOrDefault(w => w.Day == localNow.DayOfWeek);
            maxMinutes = dayRule?.DailyMaxMinutes ?? 0;
            windows = dayRule?.AllowedWindows ?? new List<string>();
            scheduleName = $"Lịch {localNow.DayOfWeek}";
            isSpecial = false;
        }

        bool inWindow = IsTimeInWindows(localNow.TimeOfDay, windows);
        bool limitReached = maxMinutes > 0 && usedPcMinutesToday >= maxMinutes;
        int remaining = maxMinutes > 0 ? Math.Max(0, maxMinutes - usedPcMinutesToday) : int.MaxValue;

        return new ScheduleEvaluation(
            ScheduleEnabled: true,
            IsWithinAllowedWindow: inWindow,
            IsDailyLimitReached: limitReached,
            DailyMaxMinutes: maxMinutes,
            RemainingMinutes: remaining,
            ActiveScheduleName: scheduleName,
            IsSpecialOverride: isSpecial);
    }

    public static bool IsTimeInWindows(TimeSpan currentTime, IReadOnlyList<string> windows)
    {
        if (windows == null || windows.Count == 0)
        {
            return true;
        }

        foreach (string raw in windows)
        {
            if (TryParseWindow(raw, out TimeSpan start, out TimeSpan end))
            {
                if (start <= end)
                {
                    if (currentTime >= start && currentTime <= end)
                    {
                        return true;
                    }
                }
                else
                {
                    // Overnight window e.g. 21:00-06:00
                    if (currentTime >= start || currentTime <= end)
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    public static bool TryParseWindow(string raw, out TimeSpan start, out TimeSpan end)
    {
        start = default;
        end = default;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string[] parts = raw.Split('-', 2, StringSplitOptions.TrimEntries);
        if (parts.Length != 2)
        {
            return false;
        }

        return TimeSpan.TryParseExact(parts[0], @"hh\:mm", CultureInfo.InvariantCulture, out start) &&
               TimeSpan.TryParseExact(parts[1], @"hh\:mm", CultureInfo.InvariantCulture, out end);
    }
}

