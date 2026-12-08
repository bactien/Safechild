using System.Text.Json;
using Microsoft.Win32;
using WebGuard.Core;

namespace WebGuard.Proxy;

/// <summary>
/// Manages per-user WinINET proxy settings under HKEY_USERS\&lt;SID&gt;\Software\Microsoft\Windows\CurrentVersion\Internet Settings.
/// Only touches targeted Standard User SIDs while their hive is loaded, and backs up original values
/// so they are cleanly restored on disable, stop, or uninstall.
/// </summary>
public sealed class PerUserProxyManager
{
    private const string InternetSettingsSubKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string ProxyOverrideValue = "localhost;127.*;10.*;172.16.*;192.168.*;<local>";

    private sealed class ProxyBackupEntry
    {
        public bool HadProxyEnable { get; set; }
        public int ProxyEnable { get; set; }
        public string? ProxyServer { get; set; }
        public string? ProxyOverride { get; set; }
    }

    private readonly object _sync = new();
    private readonly BlockLogger _logger;
    private readonly string _backupPath;
    private Dictionary<string, ProxyBackupEntry> _backups;

    public PerUserProxyManager(BlockLogger logger, string? backupPath = null)
    {
        _logger = logger;
        _backupPath = backupPath ?? WebGuardPaths.ProxyBackupPath;
        _backups = LoadBackup();
    }

    public void SyncUsers(IReadOnlyCollection<string> targetSids, int proxyPort, bool enabled)
    {
        lock (_sync)
        {
            string expectedProxy = $"127.0.0.1:{proxyPort}";
            var targetSet = enabled
                ? new HashSet<string>(targetSids, StringComparer.OrdinalIgnoreCase)
                : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            bool backupDirty = false;

            // Restore users who are no longer targeted (or if WebGuard is disabled)
            foreach (string backedUpSid in _backups.Keys.ToList())
            {
                if (!targetSet.Contains(backedUpSid))
                {
                    if (RestoreUserInternal(backedUpSid, _backups[backedUpSid]))
                    {
                        _backups.Remove(backedUpSid);
                        backupDirty = true;
                    }
                }
            }

            // Apply proxy settings to targeted Standard Users currently logged in
            foreach (string sid in targetSet)
            {
                try
                {
                    using var key = Registry.Users.OpenSubKey($@"{sid}\{InternetSettingsSubKey}", writable: true);
                    if (key == null)
                    {
                        // User hive not currently loaded (user not logged in)
                        continue;
                    }

                    if (!_backups.ContainsKey(sid))
                    {
                        object? origEnable = key.GetValue("ProxyEnable");
                        object? origServer = key.GetValue("ProxyServer");
                        object? origOverride = key.GetValue("ProxyOverride");

                        _backups[sid] = new ProxyBackupEntry
                        {
                            HadProxyEnable = origEnable != null,
                            ProxyEnable = origEnable is int i ? i : 0,
                            ProxyServer = origServer as string,
                            ProxyOverride = origOverride as string
                        };
                        backupDirty = true;
                    }

                    int currentEnable = key.GetValue("ProxyEnable") is int ce ? ce : 0;
                    string? currentServer = key.GetValue("ProxyServer") as string;
                    string? currentOverride = key.GetValue("ProxyOverride") as string;

                    if (currentEnable != 1 ||
                        !string.Equals(currentServer, expectedProxy, StringComparison.OrdinalIgnoreCase) ||
                        !string.Equals(currentOverride, ProxyOverrideValue, StringComparison.OrdinalIgnoreCase))
                    {
                        key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                        key.SetValue("ProxyServer", expectedProxy, RegistryValueKind.String);
                        key.SetValue("ProxyOverride", ProxyOverrideValue, RegistryValueKind.String);
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogError($"Failed to sync proxy registry for SID {sid}: {ex.Message}");
                }
            }

            if (backupDirty)
            {
                SaveBackup();
            }
        }
    }

    public void RestoreAll()
    {
        lock (_sync)
        {
            foreach (var kvp in _backups.ToList())
            {
                if (RestoreUserInternal(kvp.Key, kvp.Value))
                {
                    _backups.Remove(kvp.Key);
                }
            }

            SaveBackup();
        }
    }

    private bool RestoreUserInternal(string sid, ProxyBackupEntry entry)
    {
        try
        {
            using var key = Registry.Users.OpenSubKey($@"{sid}\{InternetSettingsSubKey}", writable: true);
            if (key == null)
            {
                // Hive unloaded; keep backup entry so it can be restored if user logs back in
                return false;
            }

            if (entry.HadProxyEnable)
            {
                key.SetValue("ProxyEnable", entry.ProxyEnable, RegistryValueKind.DWord);
            }
            else
            {
                key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
            }

            if (entry.ProxyServer != null)
            {
                key.SetValue("ProxyServer", entry.ProxyServer, RegistryValueKind.String);
            }
            else
            {
                key.DeleteValue("ProxyServer", throwOnMissingValue: false);
            }

            if (entry.ProxyOverride != null)
            {
                key.SetValue("ProxyOverride", entry.ProxyOverride, RegistryValueKind.String);
            }
            else
            {
                key.DeleteValue("ProxyOverride", throwOnMissingValue: false);
            }

            _logger.LogInfo($"Restored original WinINET proxy settings for SID {sid}");
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError($"Failed to restore proxy settings for SID {sid}: {ex.Message}");
            return false;
        }
    }

    private Dictionary<string, ProxyBackupEntry> LoadBackup()
    {
        try
        {
            if (!File.Exists(_backupPath))
            {
                return new Dictionary<string, ProxyBackupEntry>(StringComparer.OrdinalIgnoreCase);
            }

            string json = File.ReadAllText(_backupPath);
            var parsed = JsonSerializer.Deserialize<Dictionary<string, ProxyBackupEntry>>(json);
            return parsed != null
                ? new Dictionary<string, ProxyBackupEntry>(parsed, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, ProxyBackupEntry>(StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            return new Dictionary<string, ProxyBackupEntry>(StringComparer.OrdinalIgnoreCase);
        }
    }

    private void SaveBackup()
    {
        try
        {
            string? dir = Path.GetDirectoryName(_backupPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string json = JsonSerializer.Serialize(_backups, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_backupPath, json);
        }
        catch (Exception ex)
        {
            _logger.LogError($"Failed to save proxy backup: {ex.Message}");
        }
    }
}

