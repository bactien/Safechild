using System.Globalization;
using System.Text;
using WebGuard.Apps;

namespace WebGuard.Core;

/// <summary>
/// Exports daily per-profile usage statistics and security events to UTF-8 BOM CSV files (Excel friendly).
/// </summary>
public static class CsvReportExporter
{
    public static int ExportRange(string outputCsvPath, DateTime fromDate, DateTime toDate, string? filterSid = null, string? usageDir = null)
    {
        var reports = UsageTracker.LoadRange(fromDate, toDate, usageDir);
        var sb = new StringBuilder();
        sb.AppendLine("Date,Username,SID,TotalMinutes,StudyMinutes,GameMinutes,CreativeMinutes,OtherMinutes,WebBlocked,AppBlocked,InstallerBlocked,TopApps");

        int rowCount = 0;
        foreach (var day in reports.OrderBy(r => r.Date, StringComparer.Ordinal))
        {
            foreach (var p in day.Profiles.Values.OrderBy(x => x.Username, StringComparer.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(filterSid) &&
                    !p.Sid.Equals(filterSid, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                int totalMin = p.TotalPcSeconds / 60;
                int studyMin = GetCatMinutes(p, AppGroup.Study);
                int gameMin = GetCatMinutes(p, AppGroup.Game);
                int creativeMin = GetCatMinutes(p, AppGroup.Creative);
                int otherMin = GetCatMinutes(p, AppGroup.Other);

                string topApps = string.Join(" | ",
                    p.AppSeconds.OrderByDescending(kv => kv.Value)
                        .Take(5)
                        .Select(kv => $"{kv.Key}:{kv.Value / 60}m"));

                sb.AppendLine(string.Join(",",
                    Escape(day.Date),
                    Escape(p.Username),
                    Escape(p.Sid),
                    totalMin.ToString(CultureInfo.InvariantCulture),
                    studyMin.ToString(CultureInfo.InvariantCulture),
                    gameMin.ToString(CultureInfo.InvariantCulture),
                    creativeMin.ToString(CultureInfo.InvariantCulture),
                    otherMin.ToString(CultureInfo.InvariantCulture),
                    p.WebBlockedCount.ToString(CultureInfo.InvariantCulture),
                    p.AppBlockedCount.ToString(CultureInfo.InvariantCulture),
                    p.InstallerBlockedCount.ToString(CultureInfo.InvariantCulture),
                    Escape(topApps)));
                rowCount++;
            }
        }

        string? dir = Path.GetDirectoryName(outputCsvPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        File.WriteAllText(outputCsvPath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        return rowCount;
    }

    private static int GetCatMinutes(DailyProfileUsage p, string cat)
    {
        return p.CategorySeconds.TryGetValue(cat, out int s) ? s / 60 : 0;
    }

    private static string Escape(string? value)
    {
        string v = value ?? string.Empty;
        if (v.Contains(',') || v.Contains('"') || v.Contains('\n') || v.Contains('\r'))
        {
            return $"\"{v.Replace("\"", "\"\"")}\"";
        }
        return v;
    }
}

