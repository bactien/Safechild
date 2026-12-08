using System.Runtime.InteropServices;
using System.Security.Principal;
using WebGuard.Core;

namespace WebGuard.SystemInfo;

public sealed record LocalUserInfo(
    string Username,
    string Sid,
    bool Enabled,
    bool IsAdmin,
    bool IsBuiltInSystem);

/// <summary>
/// Enumerates local Windows user accounts, resolves their SIDs, and detects BUILTIN\Administrators membership.
/// </summary>
public static class UserResolver
{
    private const uint FILTER_NORMAL_ACCOUNT = 0x0002;
    private const uint UF_SCRIPT = 0x0001;
    private const uint UF_ACCOUNTDISABLE = 0x0002;
    private const uint UF_DONT_EXPIRE_PASSWD = 0x10000;
    private const uint USER_PRIV_USER = 1;
    private const uint MAX_PREFERRED_LENGTH = 0xFFFFFFFF;
    private const int NERR_Success = 0;

    private static readonly HashSet<string> BuiltInSystemAccounts = new(StringComparer.OrdinalIgnoreCase)
    {
        "Administrator",
        "DefaultAccount",
        "Guest",
        "WDAGUtilityAccount"
    };

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct USER_INFO_1
    {
        public string usri1_name;
        public string usri1_password;
        public uint usri1_password_age;
        public uint usri1_priv;
        public string usri1_home_dir;
        public string usri1_comment;
        public uint usri1_flags;
        public string usri1_script_path;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LOCALGROUP_USERS_INFO_0
    {
        public string lgrui0_name;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LOCALGROUP_MEMBERS_INFO_3
    {
        public string lgrmi3_domainandname;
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

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserEnum(
        string? servername,
        uint level,
        uint filter,
        out IntPtr bufptr,
        uint prefmaxlen,
        out uint entriesread,
        out uint totalentries,
        ref uint resume_handle);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserGetLocalGroups(
        string? servername,
        string username,
        uint level,
        uint flags,
        out IntPtr bufptr,
        uint prefmaxlen,
        out uint entriesread,
        out uint totalentries);

    [DllImport("netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr buffer);

    public static string GetAdministratorsGroupName()
    {
        var adminGroupSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        string ntName = adminGroupSid.Translate(typeof(NTAccount)).Value;
        int slash = ntName.IndexOf('\\');
        return slash >= 0 ? ntName[(slash + 1)..] : ntName;
    }

    public static IReadOnlyList<LocalUserInfo> GetLocalUsers()
    {
        var result = new List<LocalUserInfo>();
        string adminGroupName = GetAdministratorsGroupName();

        IntPtr buffer = IntPtr.Zero;
        uint entriesRead = 0;
        uint totalEntries = 0;
        uint resumeHandle = 0;

        int status = NetUserEnum(
            null,
            1,
            FILTER_NORMAL_ACCOUNT,
            out buffer,
            MAX_PREFERRED_LENGTH,
            out entriesRead,
            out totalEntries,
            ref resumeHandle);

        if (status != NERR_Success && status != 234 /* ERROR_MORE_DATA */)
        {
            throw new InvalidOperationException($"NetUserEnum failed with status {status}.");
        }

        try
        {
            int structSize = Marshal.SizeOf<USER_INFO_1>();
            for (uint i = 0; i < entriesRead; i++)
            {
                IntPtr itemPtr = IntPtr.Add(buffer, checked((int)(i * structSize)));
                var info = Marshal.PtrToStructure<USER_INFO_1>(itemPtr);
                if (string.IsNullOrWhiteSpace(info.usri1_name))
                {
                    continue;
                }

                string sidString = ResolveSidString(info.usri1_name);
                if (string.IsNullOrEmpty(sidString))
                {
                    continue;
                }

                bool enabled = (info.usri1_flags & UF_ACCOUNTDISABLE) == 0;
                bool isAdmin = info.usri1_priv == 2 || IsMemberOfLocalGroup(info.usri1_name, adminGroupName);
                bool isBuiltIn = BuiltInSystemAccounts.Contains(info.usri1_name) ||
                                 sidString.EndsWith("-500", StringComparison.Ordinal) ||
                                 sidString.EndsWith("-501", StringComparison.Ordinal) ||
                                 sidString.EndsWith("-503", StringComparison.Ordinal) ||
                                 sidString.EndsWith("-504", StringComparison.Ordinal);

                result.Add(new LocalUserInfo(info.usri1_name, sidString, enabled, isAdmin, isBuiltIn));
            }
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                NetApiBufferFree(buffer);
            }
        }

        return result.OrderBy(u => u.Username, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// Resolves active target SID -> Username map with built-in Anti-Lockout protection.
    /// - Mode AllStandardUsers: targets enabled Standard Users only (never Admins/System/Whitelisted).
    /// - Mode SpecificUsers with AllowNonStandardTargets=false: targets listed Standard Users only.
    /// - Mode SpecificUsers with AllowNonStandardTargets=true: allows targeting Guest (-501) and
    ///   secondary Administrators, while NEVER blocking SYSTEM, -500/-503/-504, PrimaryAdminUser,
    ///   WhitelistedUsers, or the last remaining active Administrator.
    /// </summary>
    public static Dictionary<string, string> ResolveTargetUsers(WebGuardConfig config, string? callerSid = null)
    {
        var targets = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!config.Enabled)
        {
            return targets;
        }

        var whitelist = new HashSet<string>(config.WhitelistedUsers, StringComparer.OrdinalIgnoreCase);
        var specificTargets = new HashSet<string>(config.TargetUsers, StringComparer.OrdinalIgnoreCase);
        var users = GetLocalUsers();

        // Count enabled non-built-in-500 Administrators to ensure Anti-Lockout never blocks the last active Admin
        var activeAdmins = users
            .Where(u => u.IsAdmin && u.Enabled && !u.Sid.EndsWith("-500", StringComparison.Ordinal))
            .ToList();
        int remainingUnblockedAdmins = activeAdmins.Count;

        bool IsProtectedPrimary(LocalUserInfo user)
        {
            if (!string.IsNullOrWhiteSpace(config.PrimaryAdminUser) &&
                (user.Username.Equals(config.PrimaryAdminUser, StringComparison.OrdinalIgnoreCase) ||
                 user.Sid.Equals(config.PrimaryAdminUser, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            if (!string.IsNullOrWhiteSpace(callerSid) &&
                user.Sid.Equals(callerSid, StringComparison.OrdinalIgnoreCase) &&
                user.IsAdmin)
            {
                return true;
            }

            return false;
        }

        foreach (var user in users)
        {
            // Never block built-in Administrator (-500), DefaultAccount (-503), WDAGUtilityAccount (-504), or SYSTEM
            if (user.Sid.EndsWith("-500", StringComparison.Ordinal) ||
                user.Sid.EndsWith("-503", StringComparison.Ordinal) ||
                user.Sid.EndsWith("-504", StringComparison.Ordinal) ||
                user.Sid.Equals("S-1-5-18", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (whitelist.Contains(user.Username) || whitelist.Contains(user.Sid) || IsProtectedPrimary(user))
            {
                continue;
            }

            if (string.Equals(config.Mode, TargetMode.SpecificUsers, StringComparison.OrdinalIgnoreCase))
            {
                if (!specificTargets.Contains(user.Username) && !specificTargets.Contains(user.Sid))
                {
                    continue;
                }

                bool isSecondaryAdmin = user.IsAdmin;
                bool isGuest = user.Sid.EndsWith("-501", StringComparison.Ordinal);

                if ((isSecondaryAdmin || (user.IsBuiltInSystem && !isGuest)) && !config.AllowNonStandardTargets)
                {
                    continue;
                }

                if (user.IsBuiltInSystem && !isGuest)
                {
                    continue;
                }

                if (isSecondaryAdmin)
                {
                    // Anti-Lockout: never block if it would leave zero enabled unblocked Admins
                    if (user.Enabled && remainingUnblockedAdmins <= 1)
                    {
                        continue;
                    }
                    if (user.Enabled)
                    {
                        remainingUnblockedAdmins--;
                    }
                }

                targets[user.Sid] = user.Username;
            }
            else
            {
                if (!user.IsAdmin && !user.IsBuiltInSystem && user.Enabled)
                {
                    targets[user.Sid] = user.Username;
                }
            }
        }

        return targets;
    }

    public static LocalUserInfo? ResolveAccount(string usernameOrSid)
    {
        if (string.IsNullOrWhiteSpace(usernameOrSid))
        {
            return null;
        }

        string needle = usernameOrSid.Trim();
        return GetLocalUsers().FirstOrDefault(u =>
            u.Username.Equals(needle, StringComparison.OrdinalIgnoreCase) ||
            u.Sid.Equals(needle, StringComparison.OrdinalIgnoreCase));
    }

    public static IReadOnlyList<string> GetAdminTargetWarnings(WebGuardConfig config)
    {
        var targets = ResolveTargetUsers(config);
        var usersBySid = GetLocalUsers().ToDictionary(u => u.Sid, StringComparer.OrdinalIgnoreCase);
        var warnings = new List<string>();

        foreach (string sid in targets.Keys)
        {
            if (usersBySid.TryGetValue(sid, out var user) && user.IsAdmin)
            {
                warnings.Add(
                    $"Cảnh báo bảo mật: Tài khoản '{user.Username}' đang thuộc nhóm Administrators nên vẫn có thể dùng quyền UAC để tắt/gỡ WebGuard nếu biết mật khẩu Admin. Khuyên dùng: hạ '{user.Username}' xuống Standard User.");
            }
        }

        return warnings;
    }

    public static string GetUsersGroupName()
    {
        var usersGroupSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        string ntName = usersGroupSid.Translate(typeof(NTAccount)).Value;
        int slash = ntName.IndexOf('\\');
        return slash >= 0 ? ntName[(slash + 1)..] : ntName;
    }

    /// <summary>
    /// Creates a new local Windows Standard User account (member of BUILTIN\Users only).
    /// </summary>
    public static LocalUserInfo CreateStandardLocalUser(string username, string password, string? comment = null)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            throw new ArgumentException("Tên tài khoản không được để trống.", nameof(username));
        }

        string cleanUser = username.Trim();
        if (cleanUser.Length > 20 || cleanUser.IndexOfAny(new[] { '/', '\\', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>', '"' }) >= 0)
        {
            throw new ArgumentException("Tên tài khoản Windows không hợp lệ (tối đa 20 ký tự, không chứa ký tự đặc biệt).", nameof(username));
        }

        var info = new USER_INFO_1
        {
            usri1_name = cleanUser,
            usri1_password = password ?? string.Empty,
            usri1_password_age = 0,
            usri1_priv = USER_PRIV_USER,
            usri1_home_dir = string.Empty,
            usri1_comment = comment ?? "Safechild managed Standard User",
            usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD,
            usri1_script_path = string.Empty
        };

        int status = NetUserAdd(null, 1, ref info, out _);
        if (status != NERR_Success)
        {
            string reason = status switch
            {
                2224 => "Tài khoản này đã tồn tại trên Windows.",
                2245 => "Mật khẩu không đạt chính sách độ mạnh của Windows.",
                2202 => "Tên tài khoản không hợp lệ.",
                5 => "Không đủ quyền Administrator.",
                _ => $"NetUserAdd thất bại với mã lỗi {status}."
            };
            throw new InvalidOperationException(reason);
        }

        try
        {
            string usersGroup = GetUsersGroupName();
            var member = new LOCALGROUP_MEMBERS_INFO_3
            {
                lgrmi3_domainandname = $"{Environment.MachineName}\\{cleanUser}"
            };
            int grpStatus = NetLocalGroupAddMembers(null, usersGroup, 3, ref member, 1);
            if (grpStatus != NERR_Success && grpStatus != 1378 /* ERROR_MEMBER_IN_ALIAS */)
            {
                throw new InvalidOperationException($"Không thể thêm '{cleanUser}' vào nhóm Users (mã lỗi {grpStatus}).");
            }
        }
        catch
        {
            NetUserDel(null, cleanUser);
            throw;
        }

        string sid = ResolveSidString(cleanUser);
        return new LocalUserInfo(cleanUser, sid, Enabled: true, IsAdmin: false, IsBuiltInSystem: false);
    }

    public static string ResolveSidString(string username)
    {
        try
        {
            var account = new NTAccount(Environment.MachineName, username);
            var sid = (SecurityIdentifier)account.Translate(typeof(SecurityIdentifier));
            return sid.Value;
        }
        catch
        {
            try
            {
                var account = new NTAccount(username);
                var sid = (SecurityIdentifier)account.Translate(typeof(SecurityIdentifier));
                return sid.Value;
            }
            catch
            {
                return string.Empty;
            }
        }
    }

    private static bool IsMemberOfLocalGroup(string username, string groupName)
    {
        IntPtr buffer = IntPtr.Zero;
        uint entriesRead = 0;
        uint totalEntries = 0;

        int status = NetUserGetLocalGroups(
            null,
            username,
            0,
            1, // LG_INCLUDE_INDIRECT
            out buffer,
            MAX_PREFERRED_LENGTH,
            out entriesRead,
            out totalEntries);

        if (status != NERR_Success && status != 234)
        {
            return false;
        }

        try
        {
            int structSize = Marshal.SizeOf<LOCALGROUP_USERS_INFO_0>();
            for (uint i = 0; i < entriesRead; i++)
            {
                IntPtr itemPtr = IntPtr.Add(buffer, checked((int)(i * structSize)));
                var group = Marshal.PtrToStructure<LOCALGROUP_USERS_INFO_0>(itemPtr);
                if (string.Equals(group.lgrui0_name, groupName, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                NetApiBufferFree(buffer);
            }
        }
    }
}

