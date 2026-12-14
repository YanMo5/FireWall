/*++
Module Name: cgcallout.h

Abstract:
    Shared declarations for the CrossGuard Windows Filtering Platform (WFP)
    callout driver. This is the formal Windows data plane; WinDivert is a PoC
    tool only and is never referenced from here (AI_CONTEXT.md 1.3, 11.2).

Engineering constraints encoded in this header (AI_CONTEXT.md 11.2):
  P0-1  Every FwpsPendOperation0 completion path is gated by
        FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN0 plus rundown protection.
        A pending operation is only ever created together with a flow context,
        because the flow-delete notification is the only invalidation signal
        WFP offers for completionContext. See cgpend.c.
  P0-2  No user-mode communication below PASSIVE_LEVEL. classifyFn therefore
        pends and returns; the verdict rendezvous happens on a WDF work item,
        which KMDF always runs at PASSIVE_LEVEL. See cgclassify.c.

API facts this skeleton depends on (verified against learn.microsoft.com,
November 2026):
  - FwpsPendOperation0(HANDLE completionHandle, HANDLE *completionContext):
    completionHandle comes from FWPS_INCOMING_METADATA_VALUES0.completionHandle.
    Pending is only permitted on ALE_RESOURCE_ASSIGNMENT_XXX, ALE_AUTH_LISTEN_XXX
    and ALE_AUTH_CONNECT_XXX layers, and never on a re-authorisation pass
    (STATUS_FWP_CANNOT_PEND). classifyFn must answer BLOCK +
    FWPS_CLASSIFY_OUT_FLAG_ABSORB to pend.
  - FwpsCompleteOperation0(HANDLE completionContext, PNET_BUFFER_LIST nbl):
    IRQL <= DISPATCH_LEVEL. The engine re-authorises the flow afterwards, so
    the verdict must be visible before this call returns.
  - FWPS_FILTER3 has no layerId member; inFixedValues->layerId is authoritative.
  - FwpsFlowAssociateContext0(flowId, layerId, calloutId, flowContext) fails
    with STATUS_INVALID_PARAMETER when the callout has no flowDeleteFn, so the
    association and the notification cannot be separated.
  - FwpsFlowRemoveContext0 may call flowDeleteFn synchronously (STATUS_SUCCESS)
    or asynchronously (STATUS_PENDING). Never call it while holding a lock that
    flowDeleteFn also takes.
  - FwpsCalloutUnregisterById0 returns STATUS_DEVICE_BUSY while contexts are
    still associated; each must be removed before unregistration can succeed.

Environment:
    Kernel mode (KMDF 1.15, WDM underneath), Windows 10 1809 / Server 2019 and
    later. See cgcallout.inf for the explicit OS range.

--*/

#pragma once

#include <ntddk.h>
#include <wdf.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include <ntstrsafe.h>

/* Pool tag: 'CGca' read little-endian. */
#define CG_POOL_TAG 'acGC'

/* ------------------------------------------------------------------------ */
/* ABI shared with the user-mode agent (internal/agent/windows.DriverClient). */
/* ------------------------------------------------------------------------ */

#define CG_ABI_VERSION         2u
#define CG_DRIVER_VERSION      ((1u << 16) | 0u)   /* 1.0 */

#define CG_MAX_PENDING         512u
#define CG_MAX_PENDING_REPORT  32u
#define CG_DECISION_TIMEOUT_MS 500u
#define CG_VERDICT_CACHE_SLOTS 512u
#define CG_VERDICT_CACHE_TTL_MS 30000u
#define CG_UNREGISTER_RETRIES  100u
#define CG_UNREGISTER_DELAY_MS 50u
#define CG_AGENT_ID_MAX        64u
#define CG_POLICY_NAME_MAX     64u
#define CG_JSON_MAX            384u

/* READ/WRITE access is checked by KMDF before the handler runs. */
#define CG_IOCTL_GET_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
#define CG_IOCTL_GET_PENDING \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)
#define CG_IOCTL_SUBMIT_VERDICT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define CG_IOCTL_SET_CONTEXT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#ifdef CG_FAULT_INJECT
/* Test builds only: forcibly terminate a flow without going through
 * classifyFn, which is the third-party teardown the P0 race is about. */
#define CG_IOCTL_TEST_ABORT_FLOW \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x8F0, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#endif

/* Driver state as reported to the agent; must stay in sync with
 * internal/agent/windows.DriverStatus ("ready" / "degraded" / "halted"). */
typedef enum _CG_STATE {
    CgStateHalted   = 0,   /* not ready, or unload in progress */
    CgStateReady    = 1,
    CgStateDegraded = 2    /* pending table overflow seen; fail-closed in use */
} CG_STATE;

typedef enum _CG_VERDICT {
    CgVerdictUnknown = 0,
    CgVerdictAllow   = 1,
    CgVerdictBlock   = 2
} CG_VERDICT;

typedef struct _CG_STATUS_REPLY {
    UINT32 AbiVersion;
    UINT32 DriverVersion;
    UINT32 State;              /* CG_STATE */
    UINT32 Pending;            /* outstanding FwpsPendOperation0 */
    UINT32 Completed;          /* FwpsCompleteOperation0 calls issued */
    UINT32 Suppressed;         /* completions blocked by flow deletion */
    UINT32 Timeouts;           /* verdict rendezvous timed out (fail-closed) */
    UINT32 PendFailures;       /* FwpsPendOperation0 refused */
    UINT32 AssociateFailures;  /* FwpsFlowAssociateContext0 refused */
    UINT32 OverflowDrops;      /* CG_MAX_PENDING exceeded */
    UINT32 UnsupportedLayers;  /* first-authorisation on a layer that cannot pend */
    UINT32 UnregisterFailed;   /* 1 = a callout could not be unregistered on unload */
} CG_STATUS_REPLY;

typedef struct _CG_PENDING_ENTRY {
    UINT64 FlowId;
    UINT32 LayerId;
    UINT32 Protocol;
    UINT32 LocalAddress;       /* network byte order, 0 for IPv6 entries */
    UINT32 RemoteAddress;      /* network byte order, 0 for IPv6 entries */
    UINT16 LocalPort;          /* network byte order */
    UINT16 RemotePort;         /* network byte order */
    UINT16 IsV6;
    UINT16 Reserved;
} CG_PENDING_ENTRY;

typedef struct _CG_PENDING_REPLY {
    UINT32 Count;              /* entries filled in this reply */
    UINT32 Total;              /* outstanding pending operations */
    CG_PENDING_ENTRY Entries[CG_MAX_PENDING_REPORT];
} CG_PENDING_REPLY;

typedef struct _CG_VERDICT_REQUEST {
    UINT64 FlowId;
    UINT32 Action;             /* CG_VERDICT as UINT32 */
    UINT32 Reserved;
} CG_VERDICT_REQUEST;

/* Policy context pushed by the agent before it starts classifying; surfaced in
 * the status reply and in every log record so an ETW trace can be correlated
 * with the policy bundle that produced it. */
typedef struct _CG_CONTEXT_REQUEST {
    UINT32 Version;            /* policy version */
    UINT32 Reserved;
    CHAR   AgentId[CG_AGENT_ID_MAX];
    CHAR   PolicyName[CG_POLICY_NAME_MAX];
} CG_CONTEXT_REQUEST;

/* ------------------------------------------------------------------------ */
/* Keys and identifiers                                                     */
/* ------------------------------------------------------------------------ */

/* GUID definitions live here; cgdriver.c defines INITGUID before including
 * this header so exactly one translation unit emits the symbols. */
DEFINE_GUID(GUID_DEVINTERFACE_CGCALLOUT,
            0xb1c0a1e2, 0x1f4d, 0x4a37, 0x9d, 0x2c, 0x6a, 0x51, 0x8e, 0x77, 0x30, 0xc4);

/* One callout key per layer. Stable: filters created by the agent reference
 * these GUIDs, so they must never be regenerated. */
DEFINE_GUID(CG_CALLOUT_KEY_ALE_AUTH_CONNECT_V4,
            0x3f8d5a10, 0x2c47, 0x4b8e, 0xa1, 0x39, 0x5d, 0x62, 0x8f, 0x04, 0x1b, 0x77);
DEFINE_GUID(CG_CALLOUT_KEY_ALE_AUTH_CONNECT_V6,
            0x3f8d5a11, 0x2c47, 0x4b8e, 0xa1, 0x39, 0x5d, 0x62, 0x8f, 0x04, 0x1b, 0x77);
DEFINE_GUID(CG_CALLOUT_KEY_ALE_AUTH_RECV_ACCEPT_V4,
            0x3f8d5a12, 0x2c47, 0x4b8e, 0xa1, 0x39, 0x5d, 0x62, 0x8f, 0x04, 0x1b, 0x77);
DEFINE_GUID(CG_CALLOUT_KEY_ALE_AUTH_RECV_ACCEPT_V6,
            0x3f8d5a13, 0x2c47, 0x4b8e, 0xa1, 0x39, 0x5d, 0x62, 0x8f, 0x04, 0x1b, 0x77);

/* ETW provider "CrossGuard-WFP-Callout"; the manifest GUID is authoritative,
 * the kernel side only needs the GUID to EtwWrite. */
DEFINE_GUID(CG_ETW_PROVIDER_GUID,
            0x7c4b2e63, 0x9a18, 0x4d02, 0xb5, 0x6f, 0x13, 0xc8, 0x24, 0x9a, 0x5e, 0x01);

/* Our own WFP sublayer, so the driver never depends on a user-mode-only
 * well-known GUID and the agent can see exactly where the filters live. */
DEFINE_GUID(CG_SUBLAYER_GUID,
            0x4d2a9b74, 0x6c31, 0x4f88, 0x8e, 0x27, 0x51, 0x0b, 0x93, 0x6d, 0x2e, 0x45);

typedef enum _CG_LAYER_INDEX {
    CgLayerAleAuthConnectV4 = 0,
    CgLayerAleAuthConnectV6,
    CgLayerAleAuthRecvAcceptV4,
    CgLayerAleAuthRecvAcceptV6,
    CgLayerMax
} CG_LAYER_INDEX;

/* Array-bound spelling of the sentinel; used by CG_DEVICE_CTX and the
 * registration table. */
#define CG_LAYER_MAX CgLayerMax

/* ------------------------------------------------------------------------ */
/* Flow key and the pending context                                         */
/* ------------------------------------------------------------------------ */

typedef struct _CG_FLOW_KEY {
    UINT8  Protocol;
    UINT8  IsV6;
    UINT16 LocalPort;                 /* network byte order */
    UINT16 RemotePort;                /* network byte order */
    UINT32 LocalAddress;              /* network byte order, IPv4 only */
    UINT32 RemoteAddress;             /* network byte order, IPv4 only */
    UINT8  LocalAddressV6[16];
    UINT8  RemoteAddressV6[16];
} CG_FLOW_KEY;

/* State machine of one pending operation; transitions are serialised by
 * CG_PEND_CTX.Lock. See docs/wfp-driver.md 3 for the diagram. */
typedef enum _CG_PEND_STATE {
    CgPendStatePending    = 0,  /* FwpsPendOperation0 succeeded, flow associated */
    CgPendStateCompleted  = 1,  /* FwpsCompleteOperation0 issued exactly once */
    CgPendStateSuppressed = 2   /* flow torn down first: completion forbidden */
} CG_PEND_STATE;

typedef struct _CG_DEVICE_CTX CG_DEVICE_CTX;

typedef struct _CG_PEND_CTX {
    LIST_ENTRY      ActiveEntry;      /* membership of CG_DEVICE_CTX.ActiveList */
    LIST_ENTRY      QueueEntry;       /* membership of CG_DEVICE_CTX.PendQueue */
    LIST_ENTRY      AssocEntry;       /* membership of CG_DEVICE_CTX.AssocList */
    BOOLEAN         AssocLinked;      /* guarded by CG_DEVICE_CTX.PendLock */
    struct _CG_DEVICE_CTX *DeviceCtx; /* owner, captured at creation */

    /* Guards State and FlowDeleted. Held across FwpsCompleteOperation0 so a
     * concurrent flowDeleteFn cannot slip between the check and the call. */
    KSPIN_LOCK      Lock;
    CG_PEND_STATE   State;
    BOOLEAN         FlowDeleted;      /* set once by CgFlowDeleteFn */

    /* Per-flow invalidation gate (P0-1). ExRundownCompleted is called exactly
     * once by the flow-delete path; any later acquire fails, which is what
     * stops a completion after teardown. */
    EX_RUNDOWN_REF  Rundown;
    volatile LONG   RundownCompleted;  /* InterlockedExchange-once flag */

    UINT64          FlowId;
    UINT16          LayerId;
    UINT32          CalloutId;
    HANDLE          CompletionContext;  /* from FwpsPendOperation0 */
    KEVENT          DecisionEvent;      /* signalled by a verdict or by delete */
    CG_VERDICT      Verdict;            /* preset when no rendezvous is possible */
    CG_FLOW_KEY     Key;
    LARGE_INTEGER   PendTime;
    /* Two references are taken at creation: the association reference (released
     * by flowDeleteFn, or by a failure path that never associated) and the
     * caller's, which CgPendEnqueue converts into the worker's reference. The
     * association reference is taken BEFORE FwpsFlowAssociateContext0 so a flow
     * torn down in the window before the enqueue cannot free the context. */
    volatile LONG   RefCount;
} CG_PEND_CTX;

typedef struct _CG_CACHE_SLOT {
    CG_FLOW_KEY     Key;
    CG_VERDICT      Verdict;
    LARGE_INTEGER   Stamp;
    BOOLEAN         Valid;
} CG_CACHE_SLOT;

struct _CG_DEVICE_CTX {
    WDFDEVICE       Device;
    HANDLE          EngineHandle;      /* BFE handle, kept open for DYNAMIC objects */
    WDFSPINLOCK     PendLock;          /* ActiveList, PendQueue, pending counters */
    LIST_ENTRY      ActiveList;
    LIST_ENTRY      PendQueue;
    LIST_ENTRY      AssocList;         /* live FwpsFlowAssociateContext0 entries */
    WDFWORKITEM     PendWorker;
    BOOLEAN         WorkerQueued;      /* guarded by PendLock */
    WDFSPINLOCK     CacheLock;         /* verdict cache */
    CG_CACHE_SLOT   Cache[CG_VERDICT_CACHE_SLOTS];
    BOOLEAN         CalloutRegistered[CG_LAYER_MAX];
    UINT32          CalloutIds[CG_LAYER_MAX];
    CG_STATE        State;
    CHAR            AgentId[CG_AGENT_ID_MAX];
    CHAR            PolicyName[CG_POLICY_NAME_MAX];
    UINT32          PolicyVersion;
    volatile LONG   PendingCount;
    volatile LONG   CompletedCount;
    volatile LONG   SuppressedCount;
    volatile LONG   TimeoutCount;
    volatile LONG   PendFailureCount;
    volatile LONG   AssociateFailureCount;
    volatile LONG   OverflowCount;
    /* Traffic on a layer that cannot carry a pending operation (inbound today).
     * It is blocked, so this counter is the operator's only signal that the
     * driver is enforcing more than the policy says. */
    volatile LONG   UnsupportedLayerCount;
    /* Set when FwpsCalloutUnregisterById0 could not win on unload. */
    volatile LONG   UnregisterFailed;
    volatile LONG   PermitCount;
    volatile LONG   BlockCount;
    volatile LONG   ShuttingDown;
};

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(CG_DEVICE_CTX, CgGetDeviceCtx);

/* ------------------------------------------------------------------------ */
/* cgdriver.c                                                               */
/* ------------------------------------------------------------------------ */

CG_DEVICE_CTX *CgGlobalDeviceCtx(VOID);
NTSTATUS CgRegisterCallouts(_In_ CG_DEVICE_CTX *DeviceCtx);
VOID     CgUnregisterCallouts(_In_ CG_DEVICE_CTX *DeviceCtx);
NTSTATUS CgDrainFlowContexts(_In_ CG_DEVICE_CTX *DeviceCtx);
VOID     CgSetState(_In_ CG_DEVICE_CTX *DeviceCtx, _In_ CG_STATE State);

/* Callout callbacks. One implementation for all four layers: the layer comes
 * from inFixedValues->layerId, never from the filter (FWPS_FILTER3 has no
 * layerId member). */
VOID NTAPI CgClassifyFn(
    _In_ const FWPS_INCOMING_VALUES0 *inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
    _In_opt_ void *layerData,
    _In_opt_ const void *classifyContext,
    _In_ const FWPS_FILTER3 *filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0 *classifyOut);

NTSTATUS NTAPI CgNotifyFn(
    _In_ FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    _In_opt_ const GUID *filterKey,
    _Inout_ FWPS_FILTER3 *filter);

VOID NTAPI CgFlowDeleteFn(
    _In_ UINT16 layerId,
    _In_ UINT32 calloutId,
    _In_ UINT64 flowContext);

/* ------------------------------------------------------------------------ */
/* cgpend.c                                                                 */
/* ------------------------------------------------------------------------ */

CG_PEND_CTX *CgPendCtxCreate(
    _In_ CG_DEVICE_CTX *DeviceCtx,
    _In_ const CG_FLOW_KEY *Key,
    _In_ UINT64 FlowId,
    _In_ UINT16 LayerId,
    _In_ UINT32 CalloutId);

VOID CgPendCtxReference(_In_ CG_PEND_CTX *PendCtx);
VOID CgPendCtxRelease(_In_ CG_PEND_CTX *PendCtx);
VOID CgPendCtxRetire(_In_ CG_PEND_CTX *PendCtx);

/* The one and only place that may call FwpsCompleteOperation0. */
VOID CgCompletePending(
    _In_ CG_DEVICE_CTX *DeviceCtx,
    _In_ CG_PEND_CTX *PendCtx,
    _In_ CG_VERDICT Verdict);

BOOLEAN CgPendEnqueue(_In_ CG_DEVICE_CTX *DeviceCtx, _In_ CG_PEND_CTX *PendCtx);
VOID    CgPendWorker(_In_ WDFWORKITEM WorkItem);
VOID    CgPendWaitForVerdict(_In_ CG_DEVICE_CTX *DeviceCtx, _Inout_ CG_PEND_CTX *PendCtx);

/* ------------------------------------------------------------------------ */
/* cgclassify.c                                                             */
/* ------------------------------------------------------------------------ */

CG_VERDICT CgVerdictCacheLookup(_In_ CG_DEVICE_CTX *DeviceCtx, _In_ const CG_FLOW_KEY *Key);
VOID       CgVerdictCacheFlush(_In_ CG_DEVICE_CTX *DeviceCtx);
VOID       CgVerdictCacheStore(
    _In_ CG_DEVICE_CTX *DeviceCtx,
    _In_ const CG_FLOW_KEY *Key,
    _In_ CG_VERDICT Verdict);
UINT32 CgSubmitVerdict(
    _In_ CG_DEVICE_CTX *DeviceCtx,
    _In_ UINT64 FlowId,
    _In_ CG_VERDICT Verdict);
VOID CgReportPending(_In_ CG_DEVICE_CTX *DeviceCtx, _Out_ CG_PENDING_REPLY *Reply);

/* ------------------------------------------------------------------------ */
/* cglog.c                                                                  */
/* ------------------------------------------------------------------------ */

typedef enum _CG_LOG_LEVEL {
    CgLogInfo    = 0,
    CgLogWarning = 1,
    CgLogError   = 2
} CG_LOG_LEVEL;

NTSTATUS CgLogInitialize(VOID);
VOID     CgLogTerminate(VOID);
VOID     CgLogEvent(
    _In_ CG_LOG_LEVEL Level,
    _In_ UINT32 Code,
    _In_z_ const CHAR *Event,
    _In_opt_z_ const CHAR *Detail);

/* Debug/fault-injection helper: busy-waits for the given number of
 * microseconds. Compiled out of release builds. */
VOID CgInjectDelayUs(_In_ ULONG Microseconds);
