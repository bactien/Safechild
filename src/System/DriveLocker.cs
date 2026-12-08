using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using WebGuard.Core;

namespace WebGuard.SystemInfo;

public sealed record FixedDriveInfo(string RootPath, string VolumeLabel, long TotalGb, bool IsSystemDrive);

/// <summary>
/// Controlled NTFS drive access locker per target SID for non-system fixed data drives.
/// Hard-blocks locking the Windows system drive (C:\) and tracks all applied Deny ACEs
/// in C:\ProgramData\WebGuard\locked_drives.json for clean emergency unlock &amp; uninstall.
/// </summary>
public sealed class DriveLocker
{
    private sealed class LockedDriveRecord
    {
        public string DriveRoot { get; set; } = string.Empty;
        public string Sid { get; set; } = string.Empty;
    }

    private readonly object _sync = new();
    private readonly BlockLogger _logger;
    private readonly string _statePath;

    public DriveLocker(BlockLogger logger, string? statePath = null)
    {
        _logger = logger;
        _statePath = statePath ?? WebGuardPaths.LockedDrivesPath;
    }

    public static string SystemDriveRoot =>
        (Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\").ToUpperInvariant();

    public static bool IsSystemDrive(string driveRoot)
    {
        string norm = NormalizeDriveRoot(driveRoot);
        return string.IsNullOrEmpty(norm) || norm.Equals(SystemDriveRoot, StringComparison.OrdinalIgnoreCase);
    }

    public static IReadOnlyList<FixedDriveInfo> GetFixedDrives()
    {
        var list = new List<FixedDriveInfo>();
        foreach (var d in DriveInfo.GetDrives())
        {
            if (d.DriveType != DriveType.Fixed || !d.IsReady)
            {
                continue;
            }

            string root = NormalizeDriveRoot(d.RootDirectory.FullName);
            bool isSys = IsSystemDrive(root);
            long gb = d.TotalSize / (1024L * 1024L * 1024L);
            list.Add(new FixedDriveInfo(root, string.IsNullOrWhiteSpace(d.VolumeLabel) ? "Local Disk" : d.VolumeLabel, gb, isSys));
        }

        return list;
    }

    public void SyncConfig(WebGuardConfig config, IReadOnlyDictionary<string, string> activeTargets)
    {
        lock (_sync)
        {
            var desired = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            if (config.Enabled)
            {
                var usersBySid = UserResolver.GetLocalUsers().ToDictionary(u => u.Sid, StringComparer.OrdinalIgnoreCase);
                foreach (var kv in activeTargets)
                {
                    // Extra safety: never apply NTFS Deny to any Administrator SID
                    if (usersBySid.TryGetValue(kv.Key, out var u) && u.IsAdmin)
                    {
                        continue;
                    }

                    var profile = config.FindProfileForSid(kv.Key, kv.Value);
                    if (profile == null) continue;

                    foreach (string drive in profile.LockedDrives)
                    {
                        string norm = NormalizeDriveRoot(drive);
                        if (!IsSystemDrive(norm) && Directory.Exists(norm))
                        {
                            desired.Add($"{norm}|{kv.Key}");
                        }
                    }
                }
            }

            var current = LoadRecords();
            var currentKeys = current.Select(r => $"{NormalizeDriveRoot(r.DriveRoot)}|{r.Sid}").ToHashSet(StringComparer.OrdinalIgnoreCase);

            bool changed = false;

            // Remove locks no longer desired
            foreach (var rec in current.ToList())
            {
                string key = $"{NormalizeDriveRoot(rec.DriveRoot)}|{rec.Sid}";
                if (!desired.Contains(key))
                {
                    if (SetDriveDeny(rec.DriveRoot, rec.Sid, add: false))
                    {
                        current.Remove(rec);
                        changed = true;
                    }
                }
            }

            // Add newly requested locks
            foreach (string key in desired)
            {
                if (currentKeys.Contains(key))
                {
                    continue;
                }

                string[] parts = key.Split('|', 2);
                if (parts.Length == 2 && SetDriveDeny(parts[0], parts[1], add: true))
                {
                    current.Add(new LockedDriveRecord { DriveRoot = parts[0], Sid = parts[1] });
                    changed = true;
                }
            }

            if (changed)
            {
                SaveRecords(current);
            }
        }
    }

    public int EmergencyUnlockAll()
    {
        lock (_sync)
        {
            var current = LoadRecords();
            int unlocked = 0;

            foreach (var rec in current.ToList())
            {
                if (SetDriveDeny(rec.DriveRoot, rec.Sid, add: false))
                {
                    unlocked++;
                }
            }

            SaveRecords(new List<LockedDriveRecord>());
            _logger.LogInfo($"EmergencyUnlockAll completed: unlocked {unlocked} drive/SID rule(s).");
            return unlocked;
        }
    }

    private bool SetDriveDeny(string driveRoot, string sidString, bool add)
    {
        string norm = NormalizeDriveRoot(driveRoot);
        if (IsSystemDrive(norm))
        {
            _logger.LogError($"Refused to lock/unlock system drive {norm}");
            return false;
        }

        if (!Directory.Exists(norm))
        {
            return true; // Drive disconnected; clean up tracking entry on unlock
        }

        try
        {
            var sid = new SecurityIdentifier(sidString);
            var di = new DirectoryInfo(norm);
            var sec = di.GetAccessControl(AccessControlSections.Access);
            var rule = new FileSystemAccessRule(
                sid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Deny);

            if (add)
            {
                sec.AddAccessRule(rule);
            }
            else
            {
                sec.RemoveAccessRuleAll(rule);
            }

            di.SetAccessControl(sec);
            _logger.LogInfo($"{(add ? "Locked" : "Unlocked")} drive {norm} for SID {sidString}");
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError($"DriveLocker failed ({(add ? "Lock" : "Unlock")} {norm} for {sidString}): {ex.Message}");
            return false;
        }
    }

    private static string NormalizeDriveRoot(string drive)
    {
        if (string.IsNullOrWhiteSpace(drive)) return string.Empty;
        string t = drive.Trim().ToUpperInvariant();
        if (t.Length >= 2 && char.IsLetter(t[0]) && t[1] == ':')
        {
            return $"{t[0]}:\\";
        }
        return string.Empty;
    }

    private List<LockedDriveRecord> LoadRecords()
    {
        try
        {
            if (!File.Exists(_statePath)) return new List<LockedDriveRecord>();
            return JsonSerializer.Deserialize<List<LockedDriveRecord>>(File.ReadAllText(_statePath)) ?? new List<LockedDriveRecord>();
        }
        catch
        {
            return new List<LockedDriveRecord>();
        }
    }

    private void SaveRecords(List<LockedDriveRecord> records)
    {
        try
        {
            string? dir = Path.GetDirectoryName(_statePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(_statePath, JsonSerializer.Serialize(records, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch (Exception ex)
        {
            _logger.LogError($"Failed to save locked_drives.json: {ex.Message}");
        }
    }
}

