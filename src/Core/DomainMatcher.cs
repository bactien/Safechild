using System.Collections.Concurrent;

namespace WebGuard.Core;

/// <summary>
/// Built-in domain category presets (Anti-DoH, Anti-VPN, Social, Video, Gaming).
/// </summary>
public static class DomainCategoryPresets
{
    public const string AntiDoH = "AntiDoH";
    public const string AntiVpn = "AntiVpn";
    public const string Social = "Social";
    public const string Video = "Video";
    public const string Gaming = "Gaming";

    private static readonly IReadOnlyDictionary<string, string[]> Presets =
        new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            [AntiDoH] = new[]
            {
                "dns.google",
                "dns.google.com",
                "cloudflare-dns.com",
                "mozilla.cloudflare-dns.com",
                "dns.quad9.net",
                "doh.opendns.com",
                "dns.adguard-dns.com",
                "dns.nextdns.io",
                "doh.cleanbrowsing.org"
            },
            [AntiVpn] = new[]
            {
                "protonvpn.com",
                "nordvpn.com",
                "expressvpn.com",
                "surfshark.com",
                "windscribe.com",
                "psiphon.ca",
                "1.1.1.1",
                "warp.plus",
                "ultrasurf.us",
                "hide.me",
                "tunnelbear.com"
            },
            [Social] = new[]
            {
                "facebook.com",
                "fbcdn.net",
                "instagram.com",
                "threads.net",
                "x.com",
                "twitter.com"
            },
            [Video] = new[]
            {
                "youtube.com",
                "youtu.be",
                "googlevideo.com",
                "tiktok.com",
                "tiktokcdn.com",
                "twitch.tv"
            },
            [Gaming] = new[]
            {
                "roblox.com",
                "rbxcdn.com",
                "store.steampowered.com",
                "steampowered.com",
                "epicgames.com",
                "garena.vn",
                "minecraft.net"
            }
        };

    public static IReadOnlyList<string> AllPresetNames => Presets.Keys.ToList();

    public static IReadOnlyList<string> GetDomains(string presetName)
    {
        return Presets.TryGetValue(presetName, out var list) ? list : Array.Empty<string>();
    }

    public static IEnumerable<string> ExpandPresets(IEnumerable<string> presetNames)
    {
        foreach (string name in presetNames)
        {
            if (Presets.TryGetValue(name.Trim(), out var list))
            {
                foreach (string d in list)
                {
                    yield return d;
                }
            }
        }
    }
}

/// <summary>
/// Thread-safe domain matcher supporting exact domain and wildcard subdomain matching.
/// A rule like "facebook.com" or "*.facebook.com" matches "facebook.com", "www.facebook.com",
/// and "m.alpha.facebook.com", without false-matching "myfacebook.com".
/// </summary>
public sealed class DomainMatcher
{
    private volatile HashSet<string> _domains = new(StringComparer.OrdinalIgnoreCase);

    public DomainMatcher(IEnumerable<string>? domains = null)
    {
        if (domains != null)
        {
            Update(domains);
        }
    }

    public int Count => _domains.Count;

    public IReadOnlyCollection<string> Snapshot => _domains;

    public void Update(IEnumerable<string> patterns)
    {
        var next = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in patterns)
        {
            string normalized = NormalizePattern(raw);
            if (!string.IsNullOrEmpty(normalized))
            {
                next.Add(normalized);
            }
        }

        _domains = next;
    }

    public static string NormalizePattern(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string value = raw.Trim().ToLowerInvariant();

        if (value.StartsWith("http://", StringComparison.Ordinal))
        {
            value = value["http://".Length..];
        }
        else if (value.StartsWith("https://", StringComparison.Ordinal))
        {
            value = value["https://".Length..];
        }

        int slashIdx = value.IndexOf('/');
        if (slashIdx >= 0)
        {
            value = value[..slashIdx];
        }

        int colonIdx = value.IndexOf(':');
        if (colonIdx >= 0)
        {
            value = value[..colonIdx];
        }

        while (value.StartsWith("*.", StringComparison.Ordinal))
        {
            value = value[2..];
        }

        value = value.Trim('.');
        return value;
    }

    public static string NormalizeHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return string.Empty;
        }

        string value = host.Trim().ToLowerInvariant();
        if (value.StartsWith("[", StringComparison.Ordinal))
        {
            int endBracket = value.IndexOf(']');
            if (endBracket > 0)
            {
                return value[1..endBracket];
            }
        }

        int colonIdx = value.IndexOf(':');
        if (colonIdx >= 0)
        {
            value = value[..colonIdx];
        }

        return value.TrimEnd('.');
    }

    public bool IsBlocked(string host)
    {
        string normalized = NormalizeHost(host);
        if (string.IsNullOrEmpty(normalized))
        {
            return false;
        }

        var snapshot = _domains;
        if (snapshot.Count == 0)
        {
            return false;
        }

        if (snapshot.Contains(normalized))
        {
            return true;
        }

        int dotIndex = normalized.IndexOf('.');
        while (dotIndex >= 0 && dotIndex + 1 < normalized.Length)
        {
            string parent = normalized[(dotIndex + 1)..];
            if (snapshot.Contains(parent))
            {
                return true;
            }
            dotIndex = normalized.IndexOf('.', dotIndex + 1);
        }

        return false;
    }
}

/// <summary>
/// Thread-safe per-SID domain policy store supporting per-profile blocklists,
/// category presets, allowed domain exceptions, and a global fallback matcher.
/// </summary>
public sealed class PerUserDomainMatcher
{
    private readonly DomainMatcher _fallbackBlocked = new();
    private volatile ConcurrentDictionary<string, (DomainMatcher Blocked, DomainMatcher Allowed)> _perSid =
        new(StringComparer.OrdinalIgnoreCase);

    public void UpdateFallback(IEnumerable<string> blockedDomains)
    {
        _fallbackBlocked.Update(blockedDomains);
    }

    public void UpdateProfiles(
        IEnumerable<string> globalBlockedDomains,
        IReadOnlyDictionary<string, (IReadOnlyCollection<string> Blocked, IReadOnlyCollection<string> Allowed)> perSidRules)
    {
        _fallbackBlocked.Update(globalBlockedDomains);

        var next = new ConcurrentDictionary<string, (DomainMatcher Blocked, DomainMatcher Allowed)>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in perSidRules)
        {
            next[kv.Key] = (new DomainMatcher(kv.Value.Blocked), new DomainMatcher(kv.Value.Allowed));
        }

        _perSid = next;
    }

    public bool IsBlockedForSid(string? sid, string host)
    {
        if (!string.IsNullOrEmpty(sid) && _perSid.TryGetValue(sid, out var pair))
        {
            if (pair.Allowed.IsBlocked(host))
            {
                return false;
            }

            return pair.Blocked.IsBlocked(host);
        }

        return _fallbackBlocked.IsBlocked(host);
    }
}
