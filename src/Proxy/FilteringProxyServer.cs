using System.Net;
using System.Net.Sockets;
using System.Text;
using WebGuard.Core;
using WebGuard.SystemInfo;

namespace WebGuard.Proxy;

/// <summary>
/// Local HTTP/HTTPS-SNI filtering proxy running inside the SYSTEM service.
/// Checks each incoming loopback connection's owning Windows SID via GetExtendedTcpTable + Process Token:
/// - Target Standard Users: blocked domains receive HTTP 403 (or immediate drop on SNI mismatch).
/// - Admin / Whitelisted / Non-target Users: allowed through unmodified (if they ever hit the proxy).
/// </summary>
public sealed class FilteringProxyServer : IDisposable
{
    private const int MaxHeaderBytes = 32 * 1024;
    private readonly BlockLogger _logger;
    private readonly DomainMatcher? _matcher;
    private readonly PerUserDomainMatcher? _perUserMatcher;
    private readonly Func<IPEndPoint, int, (bool Known, string Sid, string Username)> _ownerLookup;
    private readonly Action<string, string, string, string>? _onBlocked;

    private volatile HashSet<string> _targetSids = new(StringComparer.OrdinalIgnoreCase);
    private volatile bool _enabled = true;

    private TcpListener? _listenerV4;
    private TcpListener? _listenerV6;
    private CancellationTokenSource? _cts;
    private readonly List<Task> _acceptTasks = new();

    public FilteringProxyServer(
        BlockLogger logger,
        DomainMatcher matcher,
        Func<IPEndPoint, int, (bool Known, string Sid, string Username)>? ownerLookup = null,
        Action<string, string, string, string>? onBlocked = null)
    {
        _logger = logger;
        _matcher = matcher;
        _ownerLookup = ownerLookup ?? DefaultOwnerLookup;
        _onBlocked = onBlocked;
    }

    public FilteringProxyServer(
        BlockLogger logger,
        PerUserDomainMatcher perUserMatcher,
        Func<IPEndPoint, int, (bool Known, string Sid, string Username)>? ownerLookup = null,
        Action<string, string, string, string>? onBlocked = null)
    {
        _logger = logger;
        _perUserMatcher = perUserMatcher;
        _ownerLookup = ownerLookup ?? DefaultOwnerLookup;
        _onBlocked = onBlocked;
    }

    private bool IsDomainBlocked(string sid, string host)
    {
        return _perUserMatcher != null
            ? _perUserMatcher.IsBlockedForSid(sid, host)
            : (_matcher?.IsBlocked(host) ?? false);
    }

    private void RecordBlocked(string username, string sid, string protocol, string domain)
    {
        _logger.LogBlocked(username, sid, protocol, domain);
        _onBlocked?.Invoke(username, sid, protocol, domain);
    }

    public int ListeningPort { get; private set; }

    public void UpdatePolicy(IEnumerable<string> targetSids, bool enabled)
    {
        _targetSids = new HashSet<string>(targetSids, StringComparer.OrdinalIgnoreCase);
        _enabled = enabled;
    }

    public void Start(int port)
    {
        Stop();

        _cts = new CancellationTokenSource();

        _listenerV4 = new TcpListener(IPAddress.Loopback, port);
        _listenerV4.Start();
        ListeningPort = ((IPEndPoint)_listenerV4.LocalEndpoint).Port;

        _acceptTasks.Add(AcceptLoopAsync(_listenerV4, _cts.Token));

        // Optional IPv6 loopback listener (::1) on the same port when supported
        if (Socket.OSSupportsIPv6)
        {
            try
            {
                _listenerV6 = new TcpListener(IPAddress.IPv6Loopback, ListeningPort);
                _listenerV6.Start();
                _acceptTasks.Add(AcceptLoopAsync(_listenerV6, _cts.Token));
            }
            catch (Exception ex)
            {
                _logger.LogInfo($"IPv6 loopback listener skipped on port {ListeningPort}: {ex.Message}");
                _listenerV6 = null;
            }
        }

        _logger.LogInfo($"Filtering proxy listening on 127.0.0.1:{ListeningPort}");
    }

    public void Stop()
    {
        try
        {
            _cts?.Cancel();
        }
        catch
        {
            // Ignore cancellation race
        }

        try { _listenerV4?.Stop(); } catch { }
        try { _listenerV6?.Stop(); } catch { }

        if (_acceptTasks.Count > 0)
        {
            try
            {
                Task.WaitAll(_acceptTasks.ToArray(), TimeSpan.FromSeconds(2));
            }
            catch
            {
                // Ignore shutdown exceptions
            }
            _acceptTasks.Clear();
        }

        _cts?.Dispose();
        _cts = null;
        _listenerV4 = null;
        _listenerV6 = null;
    }

    private static (bool Known, string Sid, string Username) DefaultOwnerLookup(IPEndPoint clientEndPoint, int proxyPort)
    {
        bool ok = TcpConnectionOwner.TryGetOwner(clientEndPoint, proxyPort, out _, out string sid, out string username);
        return (ok, sid, username);
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                continue;
            }

            _ = Task.Run(() => HandleClientSafeAsync(client, ct), ct);
        }
    }

    private async Task HandleClientSafeAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                await HandleClientAsync(client, ct).ConfigureAwait(false);
            }
            catch
            {
                // Connection aborted / timed out / client closed
            }
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        if (client.Client.RemoteEndPoint is not IPEndPoint remoteEp)
        {
            return;
        }

        var owner = _ownerLookup(remoteEp, ListeningPort);
        bool enforceForCaller = _enabled &&
                                owner.Known &&
                                _targetSids.Contains(owner.Sid);

        NetworkStream clientStream = client.GetStream();
        var readBuffer = new byte[MaxHeaderBytes];
        int totalRead = await ReadHttpHeaderAsync(clientStream, readBuffer, ct).ConfigureAwait(false);
        if (totalRead <= 0)
        {
            return;
        }

        int headerEnd = FindHeaderEnd(readBuffer.AsSpan(0, totalRead));
        if (headerEnd < 0)
        {
            return;
        }

        string headerText = Encoding.ASCII.GetString(readBuffer, 0, headerEnd);
        int bodyOffset = headerEnd;
        int extraBytesLen = totalRead - bodyOffset;

        string[] lines = headerText.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length == 0)
        {
            return;
        }

        string[] requestLine = lines[0].Split(' ', 3);
        if (requestLine.Length < 2)
        {
            return;
        }

        string method = requestLine[0].Trim().ToUpperInvariant();
        string target = requestLine[1].Trim();
        string httpVersion = requestLine.Length >= 3 ? requestLine[2].Trim() : "HTTP/1.1";

        if (method == "CONNECT")
        {
            await HandleConnectAsync(
                clientStream,
                target,
                enforceForCaller,
                owner.Username,
                owner.Sid,
                ct).ConfigureAwait(false);
            return;
        }

        await HandlePlainHttpAsync(
            clientStream,
            method,
            target,
            httpVersion,
            lines,
            readBuffer,
            bodyOffset,
            extraBytesLen,
            enforceForCaller,
            owner.Username,
            owner.Sid,
            ct).ConfigureAwait(false);
    }

    private async Task HandleConnectAsync(
        NetworkStream clientStream,
        string authority,
        bool enforceForCaller,
        string username,
        string sid,
        CancellationToken ct)
    {
        if (!TryParseHostPort(authority, defaultPort: 443, out string host, out int port))
        {
            await SendSimpleResponseAsync(clientStream, "400 Bad Request", "Invalid CONNECT authority", ct).ConfigureAwait(false);
            return;
        }

        if (enforceForCaller && IsDomainBlocked(sid, host))
        {
            RecordBlocked(username, sid, "HTTPS-CONNECT", host);
            await SendSimpleResponseAsync(
                clientStream,
                "403 Forbidden",
                $"Blocked by WebGuard: {host} is restricted for user {username}.",
                ct).ConfigureAwait(false);
            return;
        }

        // Send 200 Connection Established so client begins TLS ClientHello
        byte[] established = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\nProxy-Agent: WebGuard\r\n\r\n");
        await clientStream.WriteAsync(established, ct).ConfigureAwait(false);

        byte[] firstChunk = new byte[4096];
        int firstRead = 0;

        if (enforceForCaller)
        {
            using var helloCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            helloCts.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                firstRead = await clientStream.ReadAsync(firstChunk, helloCts.Token).ConfigureAwait(false);
            }
            catch
            {
                return;
            }

            if (firstRead <= 0)
            {
                return;
            }

            string? sni = TlsSniParser.TryExtractSni(firstChunk.AsSpan(0, firstRead));
            if (!string.IsNullOrEmpty(sni) && IsDomainBlocked(sid, sni))
            {
                RecordBlocked(username, sid, "HTTPS-SNI", sni);
                return; // Immediately close tunnel before opening upstream connection
            }
        }

        using var upstream = new TcpClient();
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        connectCts.CancelAfter(TimeSpan.FromSeconds(10));
        await upstream.ConnectAsync(host, port, connectCts.Token).ConfigureAwait(false);
        upstream.NoDelay = true;

        NetworkStream upstreamStream = upstream.GetStream();
        if (firstRead > 0)
        {
            await upstreamStream.WriteAsync(firstChunk.AsMemory(0, firstRead), ct).ConfigureAwait(false);
        }

        await RelayBidirectionalAsync(clientStream, upstreamStream, ct).ConfigureAwait(false);
    }

    private async Task HandlePlainHttpAsync(
        NetworkStream clientStream,
        string method,
        string target,
        string httpVersion,
        string[] headerLines,
        byte[] rawBuffer,
        int bodyOffset,
        int extraBytesLen,
        bool enforceForCaller,
        string username,
        string sid,
        CancellationToken ct)
    {
        string? hostHeader = null;
        var filteredHeaders = new List<string>(headerLines.Length);
        for (int i = 1; i < headerLines.Length; i++)
        {
            string line = headerLines[i];
            if (line.StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
            {
                hostHeader = line["Host:".Length..].Trim();
            }

            filteredHeaders.Add(line);
        }

        string host;
        int port = 80;
        string originPath = "/";

        if (Uri.TryCreate(target, UriKind.Absolute, out Uri? absUri) &&
            (absUri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase)))
        {
            host = absUri.Host;
            port = absUri.IsDefaultPort ? 80 : absUri.Port;
            originPath = absUri.PathAndQuery;
            if (string.IsNullOrEmpty(hostHeader))
            {
                filteredHeaders.Insert(0, $"Host: {absUri.Authority}");
            }
        }
        else if (!string.IsNullOrEmpty(hostHeader) && TryParseHostPort(hostHeader, 80, out string h, out int p))
        {
            host = h;
            port = p;
            originPath = target.StartsWith('/') ? target : "/" + target;
        }
        else
        {
            await SendSimpleResponseAsync(clientStream, "400 Bad Request", "Missing Host header", ct).ConfigureAwait(false);
            return;
        }

        if (enforceForCaller && IsDomainBlocked(sid, host))
        {
            RecordBlocked(username, sid, "HTTP", host);
            await SendBlockedHtmlResponseAsync(clientStream, host, username, ct).ConfigureAwait(false);
            return;
        }

        using var upstream = new TcpClient();
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        connectCts.CancelAfter(TimeSpan.FromSeconds(10));
        await upstream.ConnectAsync(host, port, connectCts.Token).ConfigureAwait(false);
        upstream.NoDelay = true;

        NetworkStream upstreamStream = upstream.GetStream();

        var sb = new StringBuilder();
        sb.Append(method).Append(' ').Append(originPath).Append(' ').Append(httpVersion).Append("\r\n");
        foreach (string hLine in filteredHeaders)
        {
            sb.Append(hLine).Append("\r\n");
        }
        sb.Append("\r\n");

        byte[] outHeader = Encoding.ASCII.GetBytes(sb.ToString());
        await upstreamStream.WriteAsync(outHeader, ct).ConfigureAwait(false);

        if (extraBytesLen > 0)
        {
            await upstreamStream.WriteAsync(rawBuffer.AsMemory(bodyOffset, extraBytesLen), ct).ConfigureAwait(false);
        }

        await RelayBidirectionalAsync(clientStream, upstreamStream, ct).ConfigureAwait(false);
    }

    private static async Task<int> ReadHttpHeaderAsync(NetworkStream stream, byte[] buffer, CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(10));

        int total = 0;
        while (total < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), timeoutCts.Token).ConfigureAwait(false);
            if (read <= 0)
            {
                return total;
            }
            total += read;
            if (FindHeaderEnd(buffer.AsSpan(0, total)) >= 0)
            {
                return total;
            }
        }

        return total;
    }

    private static int FindHeaderEnd(ReadOnlySpan<byte> span)
    {
        for (int i = 0; i <= span.Length - 4; i++)
        {
            if (span[i] == '\r' && span[i + 1] == '\n' && span[i + 2] == '\r' && span[i + 3] == '\n')
            {
                return i + 4;
            }
        }
        return -1;
    }

    private static bool TryParseHostPort(string authority, int defaultPort, out string host, out int port)
    {
        host = string.Empty;
        port = defaultPort;

        if (string.IsNullOrWhiteSpace(authority))
        {
            return false;
        }

        string trimmed = authority.Trim();
        if (trimmed.StartsWith("[", StringComparison.Ordinal))
        {
            int endBracket = trimmed.IndexOf(']');
            if (endBracket <= 1)
            {
                return false;
            }

            host = trimmed[1..endBracket];
            if (endBracket + 1 < trimmed.Length && trimmed[endBracket + 1] == ':')
            {
                if (!int.TryParse(trimmed[(endBracket + 2)..], out port) || port is < 1 or > 65535)
                {
                    return false;
                }
            }
            return true;
        }

        int colonIdx = trimmed.LastIndexOf(':');
        if (colonIdx > 0 && int.TryParse(trimmed[(colonIdx + 1)..], out int parsedPort) && parsedPort is >= 1 and <= 65535)
        {
            host = trimmed[..colonIdx];
            port = parsedPort;
            return !string.IsNullOrWhiteSpace(host);
        }

        host = trimmed;
        return !string.IsNullOrWhiteSpace(host);
    }

    private static async Task RelayBidirectionalAsync(NetworkStream a, NetworkStream b, CancellationToken ct)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task t1 = PumpAsync(a, b, linked.Token);
        Task t2 = PumpAsync(b, a, linked.Token);
        await Task.WhenAny(t1, t2).ConfigureAwait(false);
        linked.Cancel();
        try { await Task.WhenAll(t1, t2).ConfigureAwait(false); } catch { }
    }

    private static async Task PumpAsync(NetworkStream source, NetworkStream dest, CancellationToken ct)
    {
        byte[] buf = new byte[16384];
        while (!ct.IsCancellationRequested)
        {
            int n = await source.ReadAsync(buf, ct).ConfigureAwait(false);
            if (n <= 0)
            {
                break;
            }
            await dest.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
        }
    }

    private static async Task SendSimpleResponseAsync(NetworkStream stream, string status, string message, CancellationToken ct)
    {
        byte[] body = Encoding.UTF8.GetBytes(message);
        string header =
            $"HTTP/1.1 {status}\r\n" +
            "Content-Type: text/plain; charset=utf-8\r\n" +
            $"Content-Length: {body.Length}\r\n" +
            "Connection: close\r\n\r\n";

        byte[] headerBytes = Encoding.ASCII.GetBytes(header);
        await stream.WriteAsync(headerBytes, ct).ConfigureAwait(false);
        await stream.WriteAsync(body, ct).ConfigureAwait(false);
    }

    private static async Task SendBlockedHtmlResponseAsync(NetworkStream stream, string domain, string username, CancellationToken ct)
    {
        string safeDomain = WebUtility.HtmlEncode(domain);
        string safeUser = WebUtility.HtmlEncode(username);
        string html =
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Blocked by WebGuard</title>" +
            "<style>body{font-family:Segoe UI,Arial,sans-serif;background:#111827;color:#f3f4f6;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}" +
            ".card{background:#1f2937;border:1px solid #374151;border-radius:12px;padding:32px;max-width:480px;text-align:center}" +
            "h1{color:#f87171;margin-top:0}code{background:#111827;padding:3px 8px;border-radius:6px;color:#fbbf24}</style></head>" +
            $"<body><div class=\"card\"><h1>Truy cập bị chặn / Access Blocked</h1>" +
            $"<p>Trang web <code>{safeDomain}</code> đã bị khóa bởi quản trị viên đối với tài khoản <strong>{safeUser}</strong>.</p>" +
            "<p style=\"color:#9ca3af;font-size:13px\">WebGuard Per-User Protection</p></div></body></html>";

        byte[] body = Encoding.UTF8.GetBytes(html);
        string header =
            "HTTP/1.1 403 Forbidden\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n" +
            $"Content-Length: {body.Length}\r\n" +
            "Connection: close\r\n\r\n";

        byte[] headerBytes = Encoding.ASCII.GetBytes(header);
        await stream.WriteAsync(headerBytes, ct).ConfigureAwait(false);
        await stream.WriteAsync(body, ct).ConfigureAwait(false);
    }

    public void Dispose()
    {
        Stop();
    }
}

