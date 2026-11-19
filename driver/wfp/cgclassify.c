/*++
Module Name: cgclassify.c

Abstract:
    The four WFP callout entry points plus the verdict rendezvous they use.

    classifyFn must never block: it runs in the TCP/IP data path, at
    IRQL == DISPATCH_LEVEL for ALE_* layers, in an arbitrary thread context that
    may not even have a user-mode caller. So it does exactly three things:

        1. answer from the verdict cache (hit: no pend at all);
        2. otherwise FwpsPendOperation0 + FwpsFlowAssociateContext0 and hand the
           flow to the PASSIVE worker (cgpend.c);
        3. answer FWP_ACTION_BLOCK with FWPS_CLASSIFY_OUT_FLAG_ABSORB, which is
           what WFP requires before it will let the callout re-authorise.

    Any failure of 1 or 2 fails closed (BLOCK). A connection that cannot be
    decided is dropped, never permitted.

    Layer identity: FWPS_FILTER3 carries no layerId member, so everything here
    uses inFixedValues->layerId. This is also why one classifyFn can serve all
    four layers while the callout *keys* stay per-layer.

--*/

#include "cgcallout.h"

/* Deliberately no alloc_text(PAGE,...): these callbacks run at DISPATCH_LEVEL. */

static CG_LAYER_INDEX CgLayerIndexFromLayerId(_In_ UINT16 LayerId);

static VOID CgClassifyPending(
    _In_ CG_DEVICE_CTX *DeviceCtx,
    _In_ const FWPS_INCOMING_VALUES0 *FixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *MetaValues,
    _In_ UINT64 FlowId,
    _In_ CG_LAYER_INDEX LayerIndex,
    _In_ const CG_FLOW_KEY *Key,
    _Inout_ FWPS_CLASSIFY_OUT0 *ClassifyOut);

/*++
Routine Description:
    Maps a WFP layer id to the dense array index used by CG_DEVICE_CTX.
    Returns CgLayerMax for any layer this driver does not register on.
--*/
static CG_LAYER_INDEX CgLayerIndexFromLayerId(_In_ UINT16 LayerId)
{
    switch (LayerId) {
    case FWPS_LAYER_ALE_AUTH_CONNECT_V4:      return CgLayerAleAuthConnectV4;
    case FWPS_LAYER_ALE_AUTH_CONNECT_V6:      return CgLayerAleAuthConnectV6;
    case FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V4:  return CgLayerAleAuthRecvAcceptV4;
    case FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V6:  return CgLayerAleAuthRecvAcceptV6;
    default:                                  return CgLayerMax;
    }
}

/*++
Routine Description:
    Reports whether FwpsPendOperation0 may be called on this layer.

    This is not a policy choice: the API itself only permits pending on the
    ALE_AUTH_CONNECT / ALE_AUTH_LISTEN / ALE_RESOURCE_* layers (cgcallout.h). A
    callout registered on any other layer must therefore answer in-place, and the
    only safe in-place answer for traffic CrossGuard cannot authorise is BLOCK.
--*/
static BOOLEAN CgLayerSupportsPend(_In_ UINT16 LayerId)
{
    switch (LayerId) {
    case FWPS_LAYER_ALE_AUTH_CONNECT_V4:
    case FWPS_LAYER_ALE_AUTH_CONNECT_V6:
        return TRUE;
    default:
        return FALSE;
    }
}

/*++
Routine Description:
    Fills the five-tuple used as the verdict-cache key. The values are already
    in network byte order in the WFP structures and are kept that way, so the
    key bytes match the agent's rendering of the same flow.
--*/
static VOID CgFlowKeyFromValues(
    _In_ const FWPS_INCOMING_VALUES0 *FixedValues,
    _In_ CG_LAYER_INDEX LayerIndex,
    _Out_ CG_FLOW_KEY *Key)
{
    RtlZeroMemory(Key, sizeof(*Key));

    switch (LayerIndex) {
    case CgLayerAleAuthConnectV4:
        Key->Protocol      = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL].value.uint8;
        Key->LocalAddress  = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_ADDRESS].value.uint32;
        Key->RemoteAddress = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
        Key->LocalPort     = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT].value.uint16;
        Key->RemotePort    = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;
        Key->IsV6          = FALSE;
        break;

    case CgLayerAleAuthConnectV6:
        Key->Protocol      = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL].value.uint8;
        RtlCopyMemory(Key->LocalAddressV6,
                      FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_ADDRESS].value.byteArray16->byteArray16,
                      sizeof(Key->LocalAddressV6));
        RtlCopyMemory(Key->RemoteAddressV6,
                      FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS].value.byteArray16->byteArray16,
                      sizeof(Key->RemoteAddressV6));
        Key->LocalPort     = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_PORT].value.uint16;
        Key->RemotePort    = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT].value.uint16;
        Key->IsV6          = TRUE;
        break;

    case CgLayerAleAuthRecvAcceptV4:
        Key->Protocol      = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_PROTOCOL].value.uint8;
        Key->LocalAddress  = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_ADDRESS].value.uint32;
        Key->RemoteAddress = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_ADDRESS].value.uint32;
        Key->LocalPort     = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_PORT].value.uint16;
        Key->RemotePort    = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_PORT].value.uint16;
        Key->IsV6          = FALSE;
        break;

    case CgLayerAleAuthRecvAcceptV6:
        Key->Protocol      = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_PROTOCOL].value.uint8;
        RtlCopyMemory(Key->LocalAddressV6,
                      FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_ADDRESS].value.byteArray16->byteArray16,
                      sizeof(Key->LocalAddressV6));
        RtlCopyMemory(Key->RemoteAddressV6,
                      FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_ADDRESS].value.byteArray16->byteArray16,
                      sizeof(Key->RemoteAddressV6));
        Key->LocalPort     = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_PORT].value.uint16;
        Key->RemotePort    = FixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_PORT].value.uint16;
        Key->IsV6          = TRUE;
        break;

    default:
        break;
    }
}

/*++
Routine Description:
    Hash of the five-tuple. Cheap and stable; collisions only cost a probe.
--*/
static ULONG CgKeyHash(_In_ const CG_FLOW_KEY *Key)
{
    ULONG hash = 2166136261u;   /* FNV-1a */
    const UINT8 *bytes = (const UINT8 *)Key;
    SIZE_T i;

    for (i = 0; i < sizeof(*Key); i++) {
        hash ^= bytes[i];
        hash *= 16777619u;
    }

    return hash;
}

static BOOLEAN CgKeyEqual(_In_ const CG_FLOW_KEY *Left, _In_ const CG_FLOW_KEY *Right)
{
    /* RtlEqualMemory is the kernel spelling of memcmp == 0. */
    return (BOOLEAN)(RtlEqualMemory(Left, Right, sizeof(*Left)) != FALSE);
}

#define CG_CACHE_PROBES 8u

/*++
Routine Description:
    Returns the cached verdict, or CgVerdictUnknown on a miss or an expired
    entry. Safe at IRQL <= DISPATCH_LEVEL (classifyFn).
--*/
CG_VERDICT CgVerdictCacheLookup(_In_ CG_DEVICE_CTX *DeviceCtx, _In_ const CG_FLOW_KEY *Key)
{
    CG_VERDICT verdict = CgVerdictUnknown;
    LARGE_INTEGER now;
    ULONG slot;
    ULONG i;

    KeQuerySystemTimePrecise(&now);

    /* Spin lock, not a mutex: this is on the classify path. */
    WdfSpinLockAcquire(DeviceCtx->CacheLock);

    slot = CgKeyHash(Key) % CG_VERDICT_CACHE_SLOTS;
    for (i = 0; i < CG_CACHE_PROBES; i++) {
        CG_CACHE_SLOT *entry = &DeviceCtx->Cache[(slot + i) % CG_VERDICT_CACHE_SLOTS];

        if (entry->Valid == FALSE) {
            break;
        }
        if (!CgKeyEqual(&entry->Key, Key)) {
            continue;
        }

        /* Expire stale entries so a verdict decided under an old policy cannot
         * outlive it. 100 ns units. */
        if (now.QuadPart - entry->Stamp.QuadPart >
            (LONGLONG)CG_VERDICT_CACHE_TTL_MS * 10000) {
            entry->Valid = FALSE;
            break;
        }

        verdict = entry->Verdict;
        break;
    }

    WdfSpinLockRelease(DeviceCtx->CacheLock);
    return verdict;
}

/*++
Routine Description:
    Drops every cached verdict.

    Called when the agent pushes a new policy context: the cache is the only thing
    the classify fast path consults, so entries decided under the previous policy
    would keep permitting connections until their TTL expired.
--*/
VOID CgVerdictCacheFlush(_In_ CG_DEVICE_CTX *DeviceCtx)
{
    ULONG i;

    WdfSpinLockAcquire(DeviceCtx->CacheLock);
    for (i = 0; i < CG_VERDICT_CACHE_SLOTS; i++) {
        DeviceCtx->Cache[i].Valid = FALSE;
    }
    WdfSpinLockRelease(DeviceCtx->CacheLock);
}

/*++
Routine Description:
    Stores a decided verdict. CgVerdictUnknown is ignored: storing "unknown"
    would turn a cache probe into a decision.
--*/
VOID CgVerdictCacheStore(
    _In_ CG_DEVICE_CTX *DeviceCtx,
    _In_ const CG_FLOW_KEY *Key,
    _In_ CG_VERDICT Verdict)
{
    ULONG slot;
    ULONG i;

    if (Verdict == CgVerdictUnknown) {
        return;
    }

    WdfSpinLockAcquire(DeviceCtx->CacheLock);

    slot = CgKeyHash(Key) % CG_VERDICT_CACHE_SLOTS;
    for (i = 0; i < CG_CACHE_PROBES; i++) {
        CG_CACHE_SLOT *entry = &DeviceCtx->Cache[(slot + i) % CG_VERDICT_CACHE_SLOTS];

        if (entry->Valid && CgKeyEqual(&entry->Key, Key)) {
            entry->Verdict = Verdict;
            KeQuerySystemTimePrecise(&entry->Stamp);
            WdfSpinLockRelease(DeviceCtx->CacheLock);
            return;
        }

        if (entry->Valid == FALSE) {
            entry->Key = *Key;
            entry->Verdict = Verdict;
            entry->Valid = TRUE;
            KeQuerySystemTimePrecise(&entry->Stamp);
            WdfSpinLockRelease(DeviceCtx->CacheLock);
            return;
        }
    }

    /* Table full for this bucket: overwrite the first probe slot. Losing an old
     * verdict only costs one extra pend. */
    DeviceCtx->Cache[slot].Key = *Key;
    DeviceCtx->Cache[slot].Verdict = Verdict;
    DeviceCtx->Cache[slot].Valid = TRUE;
    KeQuerySystemTimePrecise(&DeviceCtx->Cache[slot].Stamp);

    WdfSpinLockRelease(DeviceCtx->CacheLock);
}

/*++
Routine Description:
    Terminal BLOCK. Absorb is set only when a pend was actually installed: the
    flag tells WFP "this connection will be re-authorised", so setting it
    without a pend would strand the connection instead of dropping it.
--*/
static VOID CgClassifyBlock(_Inout_ FWPS_CLASSIFY_OUT0 *ClassifyOut, _In_ BOOLEAN Absorb)
{
    ClassifyOut->actionType = FWP_ACTION_BLOCK;
    ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    if (Absorb) {
        ClassifyOut->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
    }
}

/*++
Routine Description:
    FWPS_CALLOUT_CLASSIFY_FN3, shared by all four ALE layers.

    IRQL: DISPATCH_LEVEL on the ALE_AUTH_* layers. No waits, no allocations
    beyond a pooled context, no user-mode calls (P0-2).

    Pending is only legal on the first authorisation pass. On the
    re-authorisation pass after FwpsCompleteOperation0 the engine refuses with
    STATUS_FWP_CANNOT_PEND, which surfaces as a counted pend failure and a
    fail-closed BLOCK; that is expected behaviour, not a bug.
--*/
VOID NTAPI CgClassifyFn(
    _In_ const FWPS_INCOMING_VALUES0 *inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
    _In_opt_ void *layerData,
    _In_opt_ const void *classifyContext,
    _In_ const FWPS_FILTER3 *filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0 *classifyOut)
{
    CG_DEVICE_CTX *deviceCtx;
    CG_LAYER_INDEX layerIndex;
    CG_FLOW_KEY key;
    CG_VERDICT verdict;
    UINT64 flowId;

    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) == 0) {
        return;
    }

    deviceCtx = CgGlobalDeviceCtx();
    if (deviceCtx == NULL) {
        /* Unload in progress: no callout should reach us, fail closed anyway. */
        CgClassifyBlock(classifyOut, FALSE);
        return;
    }

    layerIndex = CgLayerIndexFromLayerId(inFixedValues->layerId);
    if (layerIndex == CgLayerMax) {
        /* Registered on a layer this build does not know about. */
        InterlockedIncrement(&deviceCtx->BlockCount);
        CgClassifyBlock(classifyOut, FALSE);
        return;
    }

    if (CgLayerSupportsPend(inFixedValues->layerId) == FALSE) {
        /* Inbound authorisation cannot be deferred to the agent: pending is
         * illegal on ALE_AUTH_RECV_ACCEPT, and completing a pend there would not
         * re-authorise the flow anyway. Blocking is the fail-closed answer, and
         * the counter tells the operator (and the agent) that the machine is
         * enforcing more than the policy says. */
        InterlockedIncrement(&deviceCtx->UnsupportedLayerCount);
        InterlockedIncrement(&deviceCtx->BlockCount);
        CgClassifyBlock(classifyOut, FALSE);
        return;
    }

    CgFlowKeyFromValues(inFixedValues, layerIndex, &key);

    /* Fast path. Covers both the re-authorisation pass after a completed pend
     * and repeated connections on a still-valid cached decision. */
    verdict = CgVerdictCacheLookup(deviceCtx, &key);
    if (verdict == CgVerdictAllow) {
        InterlockedIncrement(&deviceCtx->PermitCount);
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }
    if (verdict == CgVerdictBlock) {
        InterlockedIncrement(&deviceCtx->BlockCount);
        CgClassifyBlock(classifyOut, FALSE);
        return;
    }

    if (deviceCtx->State == CgStateHalted) {
        InterlockedIncrement(&deviceCtx->BlockCount);
        CgClassifyBlock(classifyOut, FALSE);
        return;
    }

    /* Pending requires both handles; without them there is no rendezvous. */
    if (FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_FLOW_HANDLE) == FALSE ||
        FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_COMPLETION_HANDLE) == FALSE) {
        InterlockedIncrement(&deviceCtx->PendFailureCount);
        InterlockedIncrement(&deviceCtx->BlockCount);
        CgClassifyBlock(classifyOut, FALSE);
        return;
    }

    flowId = inMetaValues->flowHandle;

    CgClassifyPending(deviceCtx, inFixedValues, inMetaValues, flowId, layerIndex, &key, classifyOut);
}

/*++
Routine Description:
    The slow path: install a pending operation, associate the flow so the
    operation can be invalidated, and hand the context to the PASSIVE worker.

    Every failure from here on is fail-closed. The pend is never left dangling:
    either the association succeeded (flowDeleteFn will always arrive and drop
    the reference) or the pend is completed inside this call.
--*/
static VOID CgClassifyPending(
    _In_ CG_DEVICE_CTX *DeviceCtx,
    _In_ const FWPS_INCOMING_VALUES0 *FixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *MetaValues,
    _In_ UINT64 FlowId,
    _In_ CG_LAYER_INDEX LayerIndex,
    _In_ const CG_FLOW_KEY *Key,
    _Inout_ FWPS_CLASSIFY_OUT0 *ClassifyOut)
{
    CG_PEND_CTX *pendCtx;
    UINT32 calloutId = DeviceCtx->CalloutIds[LayerIndex];
    NTSTATUS status;
    CHAR detail[96];

    pendCtx = CgPendCtxCreate(DeviceCtx, Key, FlowId, FixedValues->layerId, calloutId);
    if (pendCtx == NULL) {
        InterlockedIncrement(&DeviceCtx->PendFailureCount);
        InterlockedIncrement(&DeviceCtx->BlockCount);
        CgClassifyBlock(ClassifyOut, FALSE);
        return;
    }

    /* P0-1 invariant I1: the pend is created only here, and the association
     * immediately below is what lets flowDeleteFn invalidate it later. */
    status = FwpsPendOperation0(MetaValues->completionHandle, &pendCtx->CompletionContext);
    if (!NT_SUCCESS(status)) {
        InterlockedIncrement(&DeviceCtx->PendFailureCount);
        InterlockedIncrement(&DeviceCtx->BlockCount);
        RtlStringCchPrintfA(detail, RTL_NUMBER_OF(detail), "flow=%I64u layer=%u status=0x%08X",
                            FlowId, (UINT32)FixedValues->layerId, (UINT32)status);
        CgLogEvent(CgLogWarning, 4101, "cg.pend.refused", detail);
        /* Never associated, so no flowDeleteFn will ever arrive for this context:
         * both references belong to this call and both are dropped here. */
        CgPendCtxRelease(pendCtx);   /* association reference */
        CgPendCtxRelease(pendCtx);   /* caller reference */
        CgClassifyBlock(ClassifyOut, FALSE);
        return;
    }

    status = FwpsFlowAssociateContext0(FlowId,
                                       FixedValues->layerId,
                                       calloutId,
                                       (UINT64)(ULONG_PTR)pendCtx);
    if (!NT_SUCCESS(status)) {
        InterlockedIncrement(&DeviceCtx->AssociateFailureCount);
        InterlockedIncrement(&DeviceCtx->BlockCount);
        RtlStringCchPrintfA(detail, RTL_NUMBER_OF(detail), "flow=%I64u layer=%u status=0x%08X",
                            FlowId, (UINT32)FixedValues->layerId, (UINT32)status);
        CgLogEvent(CgLogError, 4106, "cg.pend.associate_failed", detail);

        CgCompletePending(DeviceCtx, pendCtx, CgVerdictBlock);
        /* The association never happened, so flowDeleteFn will never see this
         * context: drop both references before returning. */
        CgPendCtxRelease(pendCtx);   /* association reference */
        CgPendCtxRelease(pendCtx);   /* caller reference */
        CgClassifyBlock(ClassifyOut, FALSE);
        return;
    }

    /* The flow context now owns the association reference. */
    if (!CgPendEnqueue(DeviceCtx, pendCtx)) {
        /* Queue ceiling hit or shutdown: fail closed and detach. The caller's
         * reference is dropped first so the association reference is the only
         * one left; FwpsFlowRemoveContext0 may then release it synchronously
         * through flowDeleteFn, and nothing touches pendCtx afterwards. If the
         * removal is asynchronous the context stays alive (no use-after-free)
         * until the flow dies. */
        InterlockedIncrement(&DeviceCtx->BlockCount);
        CgCompletePending(DeviceCtx, pendCtx, CgVerdictBlock);
        CgPendCtxRelease(pendCtx);   /* caller reference */
        (VOID)FwpsFlowRemoveContext0(FlowId, FixedValues->layerId, calloutId);
        CgClassifyBlock(ClassifyOut, FALSE);
        return;
    }

    /* CgPendEnqueue took the worker's reference; the caller's is done. */
    CgPendCtxRelease(pendCtx);

    /* BLOCK + ABSORB is the documented precondition of FwpsPendOperation0:
     * WFP holds the connection and calls us again after the completion. */
    CgClassifyBlock(ClassifyOut, TRUE);
}

/*++
Routine Description:
    FWPS_CALLOUT_NOTIFY_FN3. Nothing to do beyond observability; the filter is
    created by the agent, not by the driver.
--*/
NTSTATUS NTAPI CgNotifyFn(
    _In_ FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    _In_opt_ const GUID *filterKey,
    _Inout_ FWPS_FILTER3 *filter)
{
    UNREFERENCED_PARAMETER(filter);

    switch (notifyType) {
    case FWPS_CALLOUT_NOTIFY_ADD_FILTER:
        CgLogEvent(CgLogInfo, 4110, "cg.filter.add", filterKey != NULL ? "key=present" : "key=none");
        break;
    case FWPS_CALLOUT_NOTIFY_DELETE_FILTER:
        CgLogEvent(CgLogInfo, 4111, "cg.filter.delete", filterKey != NULL ? "key=present" : "key=none");
        break;
    default:
        CgLogEvent(CgLogInfo, 4112, "cg.filter.other", NULL);
        break;
    }

    return STATUS_SUCCESS;
}

/*++
Routine Description:
    Delivers an agent verdict to the pending operation that owns FlowId.

    The verdict is written to the cache first, because the cache is the
    rendezvous: completing a pend causes WFP to re-authorise, and that
    re-authorisation must find the decision in the cache (see CgCompletePending).

    Lock order: PendLock then CacheLock, never the reverse.
--*/
UINT32 CgSubmitVerdict(
    _In_ CG_DEVICE_CTX *DeviceCtx,
    _In_ UINT64 FlowId,
    _In_ CG_VERDICT Verdict)
{
    PLIST_ENTRY entry;
    UINT32 matched = 0;
    BOOLEAN stale = FALSE;
    KIRQL oldIrql;

    if (Verdict != CgVerdictAllow && Verdict != CgVerdictBlock) {
        return 0;
    }

    WdfSpinLockAcquire(DeviceCtx->PendLock);

    for (entry = DeviceCtx->ActiveList.Flink;
         entry != &DeviceCtx->ActiveList;
         entry = entry->Flink) {

        CG_PEND_CTX *pendCtx = CONTAINING_RECORD(entry, CG_PEND_CTX, ActiveEntry);

        if (pendCtx->FlowId != FlowId) {
            continue;
        }

        /* Lock order: PendLock -> PendCtx->Lock -> CacheLock. CgFlowDeleteFn and
         * CgCompletePending take PendCtx->Lock without PendLock, so the order is
         * stable in both directions. */
        KeAcquireSpinLock(&pendCtx->Lock, &oldIrql);
        if (pendCtx->FlowDeleted != FALSE || pendCtx->State != CgPendStatePending) {
            /* Already decided or torn down. Publishing this verdict would
             * overwrite the fail-closed decision the worker already cached, and
             * the re-authorisation would then permit a connection the driver
             * recorded as blocked. */
            KeReleaseSpinLock(&pendCtx->Lock, oldIrql);
            stale = TRUE;
            matched = 1;
            break;
        }
        pendCtx->Verdict = Verdict;
        CgVerdictCacheStore(DeviceCtx, &pendCtx->Key, Verdict);
        /* KeSetEvent with Wait == FALSE is legal at DISPATCH_LEVEL, which is
         * where the IOCTL dispatch may land. */
        KeSetEvent(&pendCtx->DecisionEvent, IO_NO_INCREMENT, FALSE);
        KeReleaseSpinLock(&pendCtx->Lock, oldIrql);
        matched = 1;
        break;
    }

    WdfSpinLockRelease(DeviceCtx->PendLock);

    if (stale) {
        CgLogEvent(CgLogWarning, 4121, "cg.verdict.late", NULL);
    }

    if (matched == 0) {
        /* The flow already timed out, was torn down, or was never pended. There
         * is nothing to rendezvous with and the fail-closed verdict already
         * stands; count the miss so the agent can tell "late" from "unknown". */
        CgLogEvent(CgLogWarning, 4120, "cg.verdict.unmatched", NULL);
    }

    return matched;
}

/*++
Routine Description:
    Snapshot of the currently pending flows for
    IOCTL_CG_GET_PENDING. Runs at PASSIVE_LEVEL from the IOCTL handler.
--*/
VOID CgReportPending(_In_ CG_DEVICE_CTX *DeviceCtx, _Out_ CG_PENDING_REPLY *Reply)
{
    PLIST_ENTRY entry;
    UINT32 count = 0;

    RtlZeroMemory(Reply, sizeof(*Reply));

    WdfSpinLockAcquire(DeviceCtx->PendLock);

    Reply->Total = (UINT32)DeviceCtx->PendingCount;

    for (entry = DeviceCtx->ActiveList.Flink;
         entry != &DeviceCtx->ActiveList && count < CG_MAX_PENDING_REPORT;
         entry = entry->Flink) {

        CG_PEND_CTX *pendCtx = CONTAINING_RECORD(entry, CG_PEND_CTX, ActiveEntry);
        CG_PENDING_ENTRY *out = &Reply->Entries[count];

        out->FlowId        = pendCtx->FlowId;
        out->LayerId       = pendCtx->LayerId;
        out->Protocol      = pendCtx->Key.Protocol;
        out->LocalAddress  = pendCtx->Key.LocalAddress;
        out->RemoteAddress = pendCtx->Key.RemoteAddress;
        out->LocalPort     = pendCtx->Key.LocalPort;
        out->RemotePort    = pendCtx->Key.RemotePort;
        out->IsV6          = (UINT16)pendCtx->Key.IsV6;
        out->Reserved      = 0;

        count++;
    }

    WdfSpinLockRelease(DeviceCtx->PendLock);

    Reply->Count = count;
}
