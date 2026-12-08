using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using WebGuard.Core;

namespace WebGuard.SystemInfo;

/// <summary>
/// Shared process image inspection helpers + enforcement of per-profile installer blocking
/// (.msi / downloaded setup executables) when the 15-minute temporary unlock is not active.
/// </summary>
public sealed class InstallerBlocker
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    private static readonly string[] UserStagingMarkers =
    {
        "\\downloads\\",
        "\\desktop\\",
        "\\appdata\\local\\temp\\",
        "\\appdata\\local\\microsoft\\windows\\inetcache\\",
        "\\appdata\\roaming\\"
    };

    private static readonly string[] InstallerNameMarkers =
    {
        "setup",
        "install",
        "installer",
        "unins",
        "updater",
        "bootstrapper"
    };

    private readonly BlockLogger _logger;
    private readonly Action<string, string, string>? _onInstallerBlocked;

    public InstallerBlocker(BlockLogger logger, Action<string, string, string>? onInstallerBlocked = null)
    {
        _logger = logger;
        _onInstallerBlocked = onInstallerBlocked;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(
        IntPtr hProcess,
        uint dwFlags,
        StringBuilder lpExeName,
        ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    public static string? TryGetProcessImagePath(uint pid)
    {
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            if (QueryFullProcessImageNameW(hProc, 0, sb, ref size) && size > 0)
            {
                return sb.ToString();
            }
            return null;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    public static bool IsLikelyInstallerPath(string exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return false;
        }

        string lowerPath = exePath.ToLowerInvariant();
        string fileName = Path.GetFileName(lowerPath);

        if (fileName == "msiexec.exe")
        {
            return true;
        }

        bool inUserStaging = UserStagingMarkers.Any(m => lowerPath.Contains(m, StringComparison.Ordinal));
        if (!inUserStaging)
        {
            return false;
        }

        if (InstallerNameMarkers.Any(m => fileName.Contains(m, StringComparison.Ordinal)))
        {
            return true;
        }

        try
        {
            var ver = FileVersionInfo.GetVersionInfo(exePath);
            string desc = (ver.FileDescription ?? string.Empty).ToLowerInvariant();
            string prod = (ver.ProductName ?? string.Empty).ToLowerInvariant();
            return InstallerNameMarkers.Any(m => desc.Contains(m, StringComparison.Ordinal) || prod.Contains(m, StringComparison.Ordinal));
        }
        catch
        {
            return false;
        }
    }

    public void ScanAndEnforce(WebGuardConfig config, IReadOnlyDictionary<string, string> activeTargetSids)
    {
        if (!config.Enabled || config.IsInstallerUnlockActive || activeTargetSids.Count == 0)
        {
            return;
        }

        var enforceSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in activeTargetSids)
        {
            var profile = config.FindProfileForSid(kv.Key, kv.Value);
            if (profile != null && profile.BlockNewInstallers)
            {
                enforceSids.Add(kv.Key);
            }
        }

        if (enforceSids.Count == 0)
        {
            return;
        }

        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                if (proc.Id <= 4)
                {
                    continue;
                }

                if (!TcpConnectionOwner.TryGetProcessUser((uint)proc.Id, out string sid, out string username))
                {
                    continue;
                }

                if (!enforceSids.Contains(sid))
                {
                    continue;
                }

                string? imagePath = TryGetProcessImagePath((uint)proc.Id);
                if (string.IsNullOrEmpty(imagePath) || !IsLikelyInstallerPath(imagePath))
                {
                    continue;
                }

                string exeName = Path.GetFileName(imagePath);
                proc.Kill(entireProcessTree: true);
                _logger.LogBlocked(username, sid, "INSTALLER", exeName);
                _onInstallerBlocked?.Invoke(username, sid, exeName);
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
    }
}

