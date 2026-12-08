using System.Runtime.InteropServices;
using WebGuard.Core;

namespace WebGuard.Wfp;

/// <summary>
/// Enforces per-SID outbound network rules using Windows Filtering Platform (WFP).
/// For targeted Standard Users, permits loopback (127.0.0.0/8, ::1/128) so traffic can reach
/// WebGuard's local SNI filtering proxy, and blocks direct outbound HTTP/HTTPS/QUIC/DoT/DoQ ports
/// so browsers cannot bypass the proxy. Administrators/whitelisted users are completely untouched.
/// </summary>
public sealed class WfpEnforcer : IDisposable
{
    private readonly object _sync = new();
    private readonly BlockLogger _logger;
    private readonly Guid _subLayerKey;
    private readonly List<ulong> _activeFilterIds = new();
    private IntPtr _engineHandle = IntPtr.Zero;
    private bool _disposed;

    public WfpEnforcer(BlockLogger logger, Guid? subLayerKey = null)
    {
        _logger = logger;
        _subLayerKey = subLayerKey ?? WfpNative.WebGuardSublayerKey;
    }

    public int ActiveFilterCount
    {
        get
        {
            lock (_sync)
            {
                return _activeFilterIds.Count;
            }
        }
    }

    public void EnsureOpened()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(WfpEnforcer));
            }

            if (_engineHandle != IntPtr.Zero)
            {
                return;
            }

            IntPtr namePtr = Marshal.StringToHGlobalUni("WebGuard Dynamic Session");
            IntPtr descPtr = Marshal.StringToHGlobalUni("Per-User SID WFP Web Blocker");
            IntPtr subNamePtr = Marshal.StringToHGlobalUni("WebGuard Sublayer");
            IntPtr subDescPtr = Marshal.StringToHGlobalUni("Holds WebGuard per-SID outbound rules");

            try
            {
                var session = new WfpNative.FWPM_SESSION0
                {
                    sessionKey = Guid.NewGuid(),
                    displayData = new WfpNative.FWPM_DISPLAY_DATA0
                    {
                        name = namePtr,
                        description = descPtr
                    },
                    flags = WfpNative.FWPM_SESSION_FLAG_DYNAMIC,
                    txnWaitTimeoutInMSec = 5000
                };

                uint status = WfpNative.FwpmEngineOpen0(null, WfpNative.RPC_C_AUTHN_WINNT, IntPtr.Zero, ref session, out _engineHandle);
                if (status != 0)
                {
                    throw new InvalidOperationException($"FwpmEngineOpen0 failed: 0x{status:X8}");
                }

                var sublayer = new WfpNative.FWPM_SUBLAYER0
                {
                    subLayerKey = _subLayerKey,
                    displayData = new WfpNative.FWPM_DISPLAY_DATA0
                    {
                        name = subNamePtr,
                        description = subDescPtr
                    },
                    weight = 0xFF00
                };

                // Ignore FWP_E_ALREADY_EXISTS (0x80320009)
                uint subStatus = WfpNative.FwpmSubLayerAdd0(_engineHandle, ref sublayer, IntPtr.Zero);
                if (subStatus != 0 && subStatus != 0x80320009)
                {
                    throw new InvalidOperationException($"FwpmSubLayerAdd0 failed: 0x{subStatus:X8}");
                }
            }
            catch
            {
                if (_engineHandle != IntPtr.Zero)
                {
                    WfpNative.FwpmEngineClose0(_engineHandle);
                    _engineHandle = IntPtr.Zero;
                }
                throw;
            }
            finally
            {
                Marshal.FreeHGlobal(namePtr);
                Marshal.FreeHGlobal(descPtr);
                Marshal.FreeHGlobal(subNamePtr);
                Marshal.FreeHGlobal(subDescPtr);
            }
        }
    }

    public void ApplyRules(
        IReadOnlyCollection<string> targetSids,
        IReadOnlyCollection<ushort> blockedTcpPorts,
        IReadOnlyCollection<ushort> blockedUdpPorts,
        bool enabled,
        IReadOnlyDictionary<string, IReadOnlyCollection<string>>? perSidBlockedApps = null)
    {
        lock (_sync)
        {
            EnsureOpened();

            uint txStatus = WfpNative.FwpmTransactionBegin0(_engineHandle, 0);
            if (txStatus != 0)
            {
                throw new InvalidOperationException($"FwpmTransactionBegin0 failed: 0x{txStatus:X8}");
            }

            bool committed = false;
            var newFilterIds = new List<ulong>();

            try
            {
                foreach (ulong oldId in _activeFilterIds)
                {
                    // Ignore not-found during cleanup
                    WfpNative.FwpmFilterDeleteById0(_engineHandle, oldId);
                }

                if (enabled && targetSids.Count > 0)
                {
                    string sddl = BuildUsersSddl(targetSids);
                    if (!WfpNative.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                            sddl,
                            WfpNative.SDDL_REVISION_1,
                            out IntPtr pSd,
                            out uint sdLen))
                    {
                        int err = Marshal.GetLastWin32Error();
                        throw new InvalidOperationException($"ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {err} (SDDL={sddl})");
                    }

                    IntPtr sdBlobPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.FWP_BYTE_BLOB>());
                    try
                    {
                        Marshal.StructureToPtr(new WfpNative.FWP_BYTE_BLOB { size = sdLen, data = pSd }, sdBlobPtr, false);

                        // 1. Permit loopback IPv4 (127.0.0.0/8) for target users (weight 15)
                        newFilterIds.Add(AddLoopbackPermitV4(sdBlobPtr));

                        // 2. Permit loopback IPv6 (::1/128) for target users (weight 15)
                        newFilterIds.Add(AddLoopbackPermitV6(sdBlobPtr));

                        // 3. Block direct outbound TCP ports (web + VPN ports) on IPv4 & IPv6 (weight 10)
                        foreach (ushort port in blockedTcpPorts)
                        {
                            newFilterIds.Add(AddPortBlockFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, sdBlobPtr, WfpNative.IPPROTO_TCP, port));
                            newFilterIds.Add(AddPortBlockFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, sdBlobPtr, WfpNative.IPPROTO_TCP, port));
                        }

                        // 4. Block direct outbound UDP ports (QUIC/DoQ + VPN ports) on IPv4 & IPv6 (weight 10)
                        foreach (ushort port in blockedUdpPorts)
                        {
                            newFilterIds.Add(AddPortBlockFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, sdBlobPtr, WfpNative.IPPROTO_UDP, port));
                            newFilterIds.Add(AddPortBlockFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, sdBlobPtr, WfpNative.IPPROTO_UDP, port));
                        }
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(sdBlobPtr);
                        WfpNative.LocalFree(pSd);
                    }
                }

                if (enabled && perSidBlockedApps != null)
                {
                    foreach (var kvp in perSidBlockedApps)
                    {
                        if (kvp.Value.Count == 0)
                        {
                            continue;
                        }

                        string singleSddl = BuildUsersSddl(new[] { kvp.Key });
                        if (!WfpNative.ConvertStringSecurityDescriptorToSecurityDescriptorW(singleSddl, WfpNative.SDDL_REVISION_1, out IntPtr pUserSd, out uint userSdLen))
                        {
                            continue;
                        }

                        IntPtr userSdBlobPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.FWP_BYTE_BLOB>());
                        try
                        {
                            Marshal.StructureToPtr(new WfpNative.FWP_BYTE_BLOB { size = userSdLen, data = pUserSd }, userSdBlobPtr, false);
                            foreach (string exePath in kvp.Value)
                            {
                                if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
                                {
                                    continue;
                                }

                                if (WfpNative.FwpmGetAppIdFromFileName0(exePath, out IntPtr appIdPtr) == 0 && appIdPtr != IntPtr.Zero)
                                {
                                    try
                                    {
                                        newFilterIds.Add(AddAppBlockFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, userSdBlobPtr, appIdPtr));
                                        newFilterIds.Add(AddAppBlockFilter(WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6, userSdBlobPtr, appIdPtr));
                                    }
                                    finally
                                    {
                                        WfpNative.FwpmFreeMemory0(ref appIdPtr);
                                    }
                                }
                            }
                        }
                        finally
                        {
                            Marshal.FreeHGlobal(userSdBlobPtr);
                            WfpNative.LocalFree(pUserSd);
                        }
                    }
                }

                uint commitStatus = WfpNative.FwpmTransactionCommit0(_engineHandle);
                if (commitStatus != 0)
                {
                    throw new InvalidOperationException($"FwpmTransactionCommit0 failed: 0x{commitStatus:X8}");
                }

                committed = true;
                _activeFilterIds.Clear();
                _activeFilterIds.AddRange(newFilterIds);

                _logger.LogInfo($"WFP rules applied: targetUsers={targetSids.Count}, activeFilters={_activeFilterIds.Count}, enabled={enabled}");
            }
            finally
            {
                if (!committed)
                {
                    WfpNative.FwpmTransactionAbort0(_engineHandle);
                }
            }
        }
    }

    public static string BuildUsersSddl(IEnumerable<string> sids)
    {
        return "O:SYG:SYD:" + string.Concat(sids.Select(sid => $"(A;;CC;;;{sid})"));
    }

    private ulong AddLoopbackPermitV4(IntPtr sdBlobPtr)
    {
        IntPtr addrMaskPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.FWP_V4_ADDR_AND_MASK>());
        try
        {
            // 127.0.0.0/8 in host byte order
            Marshal.StructureToPtr(new WfpNative.FWP_V4_ADDR_AND_MASK
            {
                addr = 0x7F000000,
                mask = 0xFF000000
            }, addrMaskPtr, false);

            var conditions = new[]
            {
                CreateUserCondition(sdBlobPtr),
                new WfpNative.FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = WfpNative.FWP_MATCH_EQUAL,
                    conditionValue = new WfpNative.FWP_VALUE0
                    {
                        type = WfpNative.FWP_V4_ADDR_MASK,
                        ptr = addrMaskPtr
                    }
                }
            };

            return AddFilterInternal(
                "WebGuard Permit Loopback V4",
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                WfpNative.FWP_ACTION_PERMIT,
                weight: 15,
                conditions);
        }
        finally
        {
            Marshal.FreeHGlobal(addrMaskPtr);
        }
    }

    private unsafe ulong AddLoopbackPermitV6(IntPtr sdBlobPtr)
    {
        IntPtr addrMaskPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.FWP_V6_ADDR_AND_MASK>());
        try
        {
            var v6 = new WfpNative.FWP_V6_ADDR_AND_MASK
            {
                prefixLength = 128
            };
            for (int i = 0; i < 15; i++)
            {
                v6.addr[i] = 0;
            }
            v6.addr[15] = 1; // ::1

            Marshal.StructureToPtr(v6, addrMaskPtr, false);

            var conditions = new[]
            {
                CreateUserCondition(sdBlobPtr),
                new WfpNative.FWPM_FILTER_CONDITION0
                {
                    fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType = WfpNative.FWP_MATCH_EQUAL,
                    conditionValue = new WfpNative.FWP_VALUE0
                    {
                        type = WfpNative.FWP_V6_ADDR_MASK,
                        ptr = addrMaskPtr
                    }
                }
            };

            return AddFilterInternal(
                "WebGuard Permit Loopback V6",
                WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                WfpNative.FWP_ACTION_PERMIT,
                weight: 15,
                conditions);
        }
        finally
        {
            Marshal.FreeHGlobal(addrMaskPtr);
        }
    }

    private ulong AddPortBlockFilter(Guid layerKey, IntPtr sdBlobPtr, byte protocol, ushort port)
    {
        var conditions = new[]
        {
            CreateUserCondition(sdBlobPtr),
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_PROTOCOL,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0
                {
                    type = WfpNative.FWP_UINT8,
                    uint8 = protocol
                }
            },
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_IP_REMOTE_PORT,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0
                {
                    type = WfpNative.FWP_UINT16,
                    uint16 = port
                }
            }
        };

        string protoName = protocol == WfpNative.IPPROTO_TCP ? "TCP" : "UDP";
        return AddFilterInternal(
            $"WebGuard Block Direct {protoName} {port}",
            layerKey,
            WfpNative.FWP_ACTION_BLOCK,
            weight: 10,
            conditions);
    }

    private ulong AddAppBlockFilter(Guid layerKey, IntPtr sdBlobPtr, IntPtr appIdBlobPtr)
    {
        var conditions = new[]
        {
            CreateUserCondition(sdBlobPtr),
            new WfpNative.FWPM_FILTER_CONDITION0
            {
                fieldKey = WfpNative.FWPM_CONDITION_ALE_APP_ID,
                matchType = WfpNative.FWP_MATCH_EQUAL,
                conditionValue = new WfpNative.FWP_VALUE0
                {
                    type = WfpNative.FWP_BYTE_BLOB_TYPE,
                    ptr = appIdBlobPtr
                }
            }
        };

        return AddFilterInternal(
            "WebGuard Block App Network",
            layerKey,
            WfpNative.FWP_ACTION_BLOCK,
            weight: 20, // Higher than loopback permit so blocked apps cannot even use proxy
            conditions);
    }

    private static WfpNative.FWPM_FILTER_CONDITION0 CreateUserCondition(IntPtr sdBlobPtr)
    {
        return new WfpNative.FWPM_FILTER_CONDITION0
        {
            fieldKey = WfpNative.FWPM_CONDITION_ALE_USER_ID,
            matchType = WfpNative.FWP_MATCH_EQUAL,
            conditionValue = new WfpNative.FWP_VALUE0
            {
                type = WfpNative.FWP_SECURITY_DESCRIPTOR_TYPE,
                ptr = sdBlobPtr
            }
        };
    }

    private ulong AddFilterInternal(
        string name,
        Guid layerKey,
        uint actionType,
        byte weight,
        WfpNative.FWPM_FILTER_CONDITION0[] conditions)
    {
        int condSize = Marshal.SizeOf<WfpNative.FWPM_FILTER_CONDITION0>();
        IntPtr condPtr = Marshal.AllocHGlobal(condSize * conditions.Length);
        IntPtr namePtr = Marshal.StringToHGlobalUni(name);

        try
        {
            for (int i = 0; i < conditions.Length; i++)
            {
                Marshal.StructureToPtr(conditions[i], IntPtr.Add(condPtr, i * condSize), false);
            }

            var filter = new WfpNative.FWPM_FILTER0
            {
                filterKey = Guid.Empty,
                displayData = new WfpNative.FWPM_DISPLAY_DATA0
                {
                    name = namePtr,
                    description = IntPtr.Zero
                },
                flags = 0,
                providerKey = IntPtr.Zero,
                layerKey = layerKey,
                subLayerKey = _subLayerKey,
                weight = new WfpNative.FWP_VALUE0
                {
                    type = WfpNative.FWP_UINT8,
                    uint8 = weight
                },
                numFilterConditions = (uint)conditions.Length,
                filterCondition = condPtr,
                action = new WfpNative.FWPM_ACTION0
                {
                    type = actionType
                }
            };

            uint status = WfpNative.FwpmFilterAdd0(_engineHandle, ref filter, IntPtr.Zero, out ulong filterId);
            if (status != 0)
            {
                throw new InvalidOperationException($"FwpmFilterAdd0 ({name}) failed: 0x{status:X8}");
            }

            return filterId;
        }
        finally
        {
            Marshal.FreeHGlobal(condPtr);
            Marshal.FreeHGlobal(namePtr);
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            _activeFilterIds.Clear();

            if (_engineHandle != IntPtr.Zero)
            {
                WfpNative.FwpmEngineClose0(_engineHandle);
                _engineHandle = IntPtr.Zero;
            }
        }
    }
}

