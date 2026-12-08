using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using WebGuard.Core;
using WebGuard.SystemInfo;

namespace WebGuard.Tray;

public sealed class TrayHeartbeatRequest
{
    public string Sid { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string? ForegroundExePath { get; set; }
    public int IdleSeconds { get; set; }
}

public sealed class TrayHeartbeatResponse
{
    public string? WarningTitle { get; set; }
    public string? WarningMessage { get; set; }
}

/// <summary>
/// Lightweight user-session companion (--tray) running without Admin privileges.
/// Reports active foreground window + idle time over a Named Pipe to WebGuardService
/// and displays countdown/expiry warnings directly in the user's desktop session.
/// </summary>
public static class UserSessionTray
{
    private const uint MB_OK = 0x00000000;
    private const uint MB_ICONWARNING = 0x00000030;
    private const uint MB_TOPMOST = 0x00040000;

    [StructLayout(LayoutKind.Sequential)]
    private struct LASTINPUTINFO
    {
        public uint cbSize;
        public uint dwTime;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxTimeoutW(
        IntPtr hwnd,
        string lpText,
        string lpCaption,
        uint uType,
        ushort wLanguageId,
        uint dwMilliseconds);

    public static async Task<int> RunAsync()
    {
        using var id = WindowsIdentity.GetCurrent();
        string sid = id.User?.Value ?? string.Empty;
        string name = id.Name.Contains('\\') ? id.Name[(id.Name.IndexOf('\\') + 1)..] : id.Name;

        using var mutex = new Mutex(true, $@"Local\SafechildTray_{sid}", out bool isFirst);
        if (!isFirst)
        {
            return 0;
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        while (!cts.IsCancellationRequested)
        {
            try
            {
                var req = new TrayHeartbeatRequest
                {
                    Sid = sid,
                    Username = name,
                    ForegroundExePath = TryGetForegroundExePath(),
                    IdleSeconds = GetIdleSeconds()
                };

                using var pipe = new NamedPipeClientStream(".", WebGuardPaths.TrayPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
                await pipe.ConnectAsync(1500, cts.Token).ConfigureAwait(false);

                byte[] outBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(req) + "\n");
                await pipe.WriteAsync(outBytes, cts.Token).ConfigureAwait(false);
                await pipe.FlushAsync(cts.Token).ConfigureAwait(false);

                using var reader = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);
                string? respLine = await reader.ReadLineAsync(cts.Token).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(respLine))
                {
                    var resp = JsonSerializer.Deserialize<TrayHeartbeatResponse>(respLine);
                    if (resp != null && !string.IsNullOrEmpty(resp.WarningMessage))
                    {
                        string title = resp.WarningTitle ?? "Safechild Thông báo";
                        string msg = resp.WarningMessage;
                        _ = Task.Run(() => MessageBoxTimeoutW(IntPtr.Zero, msg, title, MB_OK | MB_ICONWARNING | MB_TOPMOST, 0, 12000));
                    }
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // Service may not be running yet; retry silently
            }

            try
            {
                await Task.Delay(2000, cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        return 0;
    }

    private static string? TryGetForegroundExePath()
    {
        IntPtr hwnd = GetForegroundWindow();
        if (hwnd == IntPtr.Zero) return null;
        _ = GetWindowThreadProcessId(hwnd, out uint pid);
        return pid > 4 ? InstallerBlocker.TryGetProcessImagePath(pid) : null;
    }

    private static int GetIdleSeconds()
    {
        var lii = new LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<LASTINPUTINFO>() };
        if (!GetLastInputInfo(ref lii))
        {
            return 0;
        }
        uint idleMs = unchecked((uint)Environment.TickCount - lii.dwTime);
        return (int)(idleMs / 1000);
    }
}

