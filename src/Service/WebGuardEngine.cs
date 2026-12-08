using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using WebGuard.Apps;
using WebGuard.Core;
using WebGuard.Proxy;
using WebGuard.SystemInfo;
using WebGuard.Tray;
using WebGuard.Wfp;

namespace WebGuard.Service;

/// <summary>
/// Orchestrates config hot-reloading, per-SID domain matching, WFP enforcement (web + VPN ports + app IDs),
/// WinINET proxy sync, InstallerBlocker, AppMonitorService, UsageTracker, DriveLocker, and Tray Named Pipe IPC.
/// </summary>
public sealed class WebGuardEngine : IDisposable
{
    private readonly object _reloadLock = new();
    private readonly BlockLogger _logger;
    private readonly PerUserDomainMatcher _matcher;
    private readonly WfpEnforcer _wfp;
    private readonly PerUserProxyManager _proxyManager;
    private readonly FilteringProxyServer _proxyServer;
    private readonly UsageTracker _usageTracker;
    private readonly AppMonitorService _appMonitor;
    private readonly InstallerBlocker _installerBlocker;
    private readonly DriveLocker _driveLocker;

    private FileSystemWatcher? _watcher;
    private Timer? _debounceTimer;
    private CancellationTokenSource? _loopCts;
    private Task? _reconcileTask;
    private Task? _pipeTask;

    private WebGuardConfig _currentConfig = new();
    private Dictionary<string, string> _currentTargets = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, IReadOnlyCollection<string>> _lastAppNetBlocks = new(StringComparer.OrdinalIgnoreCase);

    public WebGuardEngine()
    {
        _logger = new BlockLogger();
        _matcher = new PerUserDomainMatcher();
        _wfp = new WfpEnforcer(_logger);
        _proxyManager = new PerUserProxyManager(_logger);
        _usageTracker = new UsageTracker();
        _appMonitor = new AppMonitorService(_logger, _usageTracker);
        _installerBlocker = new InstallerBlocker(_logger, (user, sid, exe) =>
            _usageTracker.RecordEvent(sid, user, "InstallerBlocked", exe, "Blocked installer while locked"));
        _driveLocker = new DriveLocker(_logger);
        _proxyServer = new FilteringProxyServer(
            _logger,
            _matcher,
            onBlocked: (user, sid, proto, domain) =>
                _usageTracker.RecordEvent(sid, user, "WebBlocked", domain, proto));
    }

    public void Start()
    {
        _logger.LogInfo("WebGuardEngine starting...");
        Reload();

        _proxyServer.Start(_currentConfig.ProxyPort);
        StartConfigWatcher();

        _loopCts = new CancellationTokenSource();
        _reconcileTask = Task.Run(() => ReconcileLoopAsync(_loopCts.Token));
        _pipeTask = Task.Run(() => TrayPipeLoopAsync(_loopCts.Token));
        _logger.LogInfo("WebGuardEngine started successfully.");
    }

    public void Reload()
    {
        lock (_reloadLock)
        {
            var config = WebGuardConfig.LoadOrCreate(hardenAcl: true);
            _logger.UpdateMaxSizeKb(config.MaxLogSizeKb);

            var targets = UserResolver.ResolveTargetUsers(config);
            var targetSids = targets.Keys.ToList();

            var perSidDomains = new Dictionary<string, (IReadOnlyCollection<string> Blocked, IReadOnlyCollection<string> Allowed)>(StringComparer.OrdinalIgnoreCase);
            foreach (var kv in targets)
            {
                perSidDomains[kv.Key] = config.ResolveDomainsForSid(kv.Key, kv.Value);
            }
            _matcher.UpdateProfiles(config.GetEffectiveGlobalBlockedDomains(), perSidDomains);

            bool portChanged = _proxyServer.ListeningPort != 0 && _proxyServer.ListeningPort != config.ProxyPort;
            _currentConfig = config;
            _currentTargets = targets;

            _proxyServer.UpdatePolicy(targetSids, config.Enabled);
            if (portChanged)
            {
                _proxyServer.Start(config.ProxyPort);
            }

            ApplyWfpFromCurrentState();
            _proxyManager.SyncUsers(targetSids, config.ProxyPort, config.Enabled);
            _driveLocker.SyncConfig(config, targets);

            string targetSummary = targetSids.Count == 0
                ? "(none)"
                : string.Join(", ", targets.Select(kv => $"{kv.Value}[{kv.Key}]"));
            _logger.LogInfo($"Policy reloaded: Enabled={config.Enabled}, Mode={config.Mode}, Profiles={config.Profiles.Count}, Targets={targetSummary}");
        }
    }

    public async Task StopAsync()
    {
        _logger.LogInfo("WebGuardEngine stopping...");

        try
        {
            _watcher?.Dispose();
            _watcher = null;
            _debounceTimer?.Dispose();
            _debounceTimer = null;

            _loopCts?.Cancel();
            if (_reconcileTask != null)
            {
                await _reconcileTask.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            }
            if (_pipeTask != null)
            {
                await _pipeTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            }
        }
        catch
        {
            // Ignore shutdown timing errors
        }

        _usageTracker.Flush(force: true);
        _proxyServer.Stop();
        _wfp.Dispose();
        _proxyManager.RestoreAll();
        _logger.LogInfo("WebGuardEngine stopped cleanly.");
    }

    private void ApplyWfpFromCurrentState()
    {
        var tcpPorts = new HashSet<ushort>(_currentConfig.BlockedTcpPorts);
        var udpPorts = new HashSet<ushort>(_currentConfig.BlockedUdpPorts);

        if (_currentConfig.BlockVpnPorts)
        {
            foreach (ushort p in _currentConfig.BlockedVpnTcpPorts) tcpPorts.Add(p);
            foreach (ushort p in _currentConfig.BlockedVpnUdpPorts) udpPorts.Add(p);
        }

        _wfp.ApplyRules(
            _currentTargets.Keys.ToList(),
            tcpPorts.ToList(),
            udpPorts.ToList(),
            _currentConfig.Enabled,
            _lastAppNetBlocks);
    }

    private void StartConfigWatcher()
    {
        try
        {
            Directory.CreateDirectory(WebGuardPaths.DataDir);
            _debounceTimer = new Timer(_ =>
            {
                try
                {
                    Reload();
                }
                catch (Exception ex)
                {
                    _logger.LogError($"Config hot-reload failed: {ex.Message}");
                }
            }, null, Timeout.Infinite, Timeout.Infinite);

            _watcher = new FileSystemWatcher(WebGuardPaths.DataDir, Path.GetFileName(WebGuardPaths.ConfigPath))
            {
                NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.CreationTime | NotifyFilters.FileName,
                EnableRaisingEvents = true
            };

            FileSystemEventHandler onChanged = (_, _) => _debounceTimer?.Change(500, Timeout.Infinite);
            RenamedEventHandler onRenamed = (_, _) => _debounceTimer?.Change(500, Timeout.Infinite);

            _watcher.Changed += onChanged;
            _watcher.Created += onChanged;
            _watcher.Renamed += onRenamed;
        }
        catch (Exception ex)
        {
            _logger.LogError($"Failed to start FileSystemWatcher: {ex.Message}");
        }
    }

    private async Task ReconcileLoopAsync(CancellationToken ct)
    {
        int tick = 0;
        const int intervalSec = 2;

        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(intervalSec), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            tick++;
            try
            {
                lock (_reloadLock)
                {
                    // Every 16s (8 ticks), re-resolve local users in case a new Standard User was created
                    if (tick % 8 == 0)
                    {
                        var latestTargets = UserResolver.ResolveTargetUsers(_currentConfig);
                        bool changed = latestTargets.Count != _currentTargets.Count ||
                                       latestTargets.Keys.Any(k => !_currentTargets.ContainsKey(k));
                        if (changed)
                        {
                            _currentTargets = latestTargets;
                            var sids = _currentTargets.Keys.ToList();
                            _proxyServer.UpdatePolicy(sids, _currentConfig.Enabled);
                            ApplyWfpFromCurrentState();
                            _driveLocker.SyncConfig(_currentConfig, _currentTargets);
                        }
                    }

                    // Enforce per-profile installer blocking + app usage/schedule limits
                    _installerBlocker.ScanAndEnforce(_currentConfig, _currentTargets);
                    var nextAppBlocks = _appMonitor.EnforceTick(_currentConfig, _currentTargets, intervalSec);

                    if (!AppBlockMapsEqual(_lastAppNetBlocks, nextAppBlocks))
                    {
                        _lastAppNetBlocks = new Dictionary<string, IReadOnlyCollection<string>>(nextAppBlocks, StringComparer.OrdinalIgnoreCase);
                        ApplyWfpFromCurrentState();
                    }

                    // Re-enforce WinINET proxy registry keys for logged-in targeted users
                    _proxyManager.SyncUsers(_currentTargets.Keys.ToList(), _currentConfig.ProxyPort, _currentConfig.Enabled);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError($"Reconcile tick failed: {ex.Message}");
            }
        }
    }

    private async Task TrayPipeLoopAsync(CancellationToken ct)
    {
        var pipeSecurity = new PipeSecurity();
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));

        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var server = NamedPipeServerStreamAcl.Create(
                    WebGuardPaths.TrayPipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    0,
                    0,
                    pipeSecurity);

                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);

                using var reader = new StreamReader(server, Encoding.UTF8, leaveOpen: true);
                string? line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(line))
                {
                    var req = JsonSerializer.Deserialize<TrayHeartbeatRequest>(line);
                    var resp = new TrayHeartbeatResponse();

                    if (req != null && !string.IsNullOrEmpty(req.Sid))
                    {
                        lock (_reloadLock)
                        {
                            if (_currentTargets.ContainsKey(req.Sid))
                            {
                                _appMonitor.ReportForegroundHeartbeat(req.Sid, req.Username, req.ForegroundExePath, req.IdleSeconds, _currentConfig);
                                var warn = _appMonitor.DequeueNotification(req.Sid);
                                if (warn != null)
                                {
                                    resp.WarningTitle = warn.Title;
                                    resp.WarningMessage = warn.Message;
                                }
                            }
                        }
                    }

                    byte[] outBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(resp) + "\n");
                    await server.WriteAsync(outBytes, ct).ConfigureAwait(false);
                    await server.FlushAsync(ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                await Task.Delay(500, ct).ConfigureAwait(false);
            }
        }
    }

    private static bool AppBlockMapsEqual(
        IReadOnlyDictionary<string, IReadOnlyCollection<string>> a,
        IReadOnlyDictionary<string, IReadOnlyCollection<string>> b)
    {
        if (a.Count != b.Count) return false;
        foreach (var kv in a)
        {
            if (!b.TryGetValue(kv.Key, out var listB) || listB.Count != kv.Value.Count) return false;
            var setB = new HashSet<string>(listB, StringComparer.OrdinalIgnoreCase);
            if (!kv.Value.All(setB.Contains)) return false;
        }
        return true;
    }

    public void Dispose()
    {
        _watcher?.Dispose();
        _debounceTimer?.Dispose();
        _loopCts?.Dispose();
        _usageTracker.Flush(force: true);
        _proxyServer.Dispose();
        _wfp.Dispose();
    }
}
