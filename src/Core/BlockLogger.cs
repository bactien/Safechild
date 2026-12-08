using System.Text;

namespace WebGuard.Core;

/// <summary>
/// Thread-safe rotating logger for blocked domain events and service diagnostics.
/// </summary>
public sealed class BlockLogger
{
    private readonly object _sync = new();
    private readonly string _blockLogPath;
    private readonly string _serviceLogPath;
    private volatile int _maxLogBytes;

    public BlockLogger(string? blockLogPath = null, string? serviceLogPath = null, int maxLogSizeKb = 2048)
    {
        _blockLogPath = blockLogPath ?? WebGuardPaths.BlockLogPath;
        _serviceLogPath = serviceLogPath ?? WebGuardPaths.ServiceLogPath;
        _maxLogBytes = Math.Max(64, maxLogSizeKb) * 1024;
    }

    public void UpdateMaxSizeKb(int maxLogSizeKb)
    {
        _maxLogBytes = Math.Max(64, maxLogSizeKb) * 1024;
    }

    public void LogBlocked(string username, string sid, string protocol, string domain)
    {
        string line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} | BLOCKED | user={username} ({sid}) | proto={protocol} | domain={domain}";
        WriteLine(_blockLogPath, line);
    }

    public void LogInfo(string message)
    {
        string line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} | INFO | {message}";
        WriteLine(_serviceLogPath, line);
    }

    public void LogError(string message)
    {
        string line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} | ERROR | {message}";
        WriteLine(_serviceLogPath, line);
    }

    public static IReadOnlyList<string> ReadTail(string path, int maxLines)
    {
        if (!File.Exists(path) || maxLines <= 0)
        {
            return Array.Empty<string>();
        }

        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var reader = new StreamReader(fs, Encoding.UTF8);
        var queue = new Queue<string>(maxLines);
        while (reader.ReadLine() is { } line)
        {
            if (queue.Count == maxLines)
            {
                queue.Dequeue();
            }
            queue.Enqueue(line);
        }

        return queue.ToArray();
    }

    private void WriteLine(string path, string line)
    {
        lock (_sync)
        {
            try
            {
                string? dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                RotateIfNeeded(path);
                File.AppendAllText(path, line + Environment.NewLine, Encoding.UTF8);
            }
            catch
            {
                // Avoid crashing service pipeline on transient log I/O failure.
            }
        }
    }

    private void RotateIfNeeded(string path)
    {
        if (!File.Exists(path))
        {
            return;
        }

        var info = new FileInfo(path);
        if (info.Length < _maxLogBytes)
        {
            return;
        }

        string archive = path + ".1";
        File.Move(path, archive, overwrite: true);
    }
}

