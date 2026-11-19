/*++
Module Name: cgdriver.c

Abstract:
    DriverEntry, control device, callout registration and the IOCTL surface for
    the CrossGuard WFP callout driver. Non-PnP: there is no EvtDeviceAdd.

    Load order (all of it must succeed before classifyFn may run):
        DriverEntry        -> WdfDriverCreate (WdfDriverInitNonPnpDriver), ETW
        CgCreateControlDevice -> device context, spin locks, work item, IOCTL
                              queue, device interface
        CgRegisterCallouts -> FwpsCalloutRegister0 + FwpmCalloutAdd0 + one
                              terminating filter per layer on our own sublayer
        state = CgStateReady

    Unload order is the exact mirror, and the callout unregistration has to win
    a race against WFP before anything is freed:
        state = CgStateHalted, g_CgDeviceCtx = NULL   (no new pends)
        CgDrainFlowContexts                           (remove every flow context)
        CgUnregisterCallouts                          (retry on STATUS_DEVICE_BUSY)
        WdfWorkItemFlush                              (last worker may still run)
        CgLogTerminate

    Note: this is a non-PnP control device, not a filter attached to a device
    stack: WFP is an existing engine, not a device this driver owns.

--*/

#define INITGUID
#include "cgcallout.h"

/* Global for classifyFn/flowDeleteFn: WFP callbacks receive no device handle.
 * Written only while no callout can run (registration ordering), read from
 * DISPATCH_LEVEL, hence the interlocked accessors. */
static CG_DEVICE_CTX *g_CgDeviceCtx = NULL;

CG_DEVICE_CTX *CgGlobalDeviceCtx(VOID)
{
    return (CG_DEVICE_CTX *)InterlockedCompareExchangePointer(
        (PVOID volatile *)&g_CgDeviceCtx, NULL, NULL);
}

VOID CgSetState(_In_ CG_DEVICE_CTX *DeviceCtx, _In_ CG_STATE State)
{
    if (DeviceCtx->State != State) {
        DeviceCtx->State = State;
        CgLogEvent(State == CgStateReady ? CgLogInfo : CgLogWarning, 4000, "cg.state", NULL);
    }
}

DRIVER_INITIALIZE DriverEntry;

EVT_WDF_OBJECT_CONTEXT_CLEANUP CgEvtDeviceCleanup;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL CgEvtIoDeviceControl;
EVT_WDF_FILE_CLEANUP CgEvtFileCleanup;

static NTSTATUS CgCreateControlDevice(_In_ WDFDRIVER Driver, _Out_ WDFDEVICE *DeviceOut);
static NTSTATUS CgInitializeDeviceCtx(_In_ WDFDEVICE Device, _Inout_ CG_DEVICE_CTX *DeviceCtx);
static NTSTATUS CgRegisterEngineObjects(_In_ CG_DEVICE_CTX *DeviceCtx);
static VOID CgEvtDriverCleanup(_In_ WDFOBJECT DriverObject);
static VOID CgHandleGetStatus(_In_ CG_DEVICE_CTX *DeviceCtx, _Inout_ CG_STATUS_REPLY *Reply);
static NTSTATUS CgHandleSetContext(_In_ CG_DEVICE_CTX *DeviceCtx, _In_ const CG_CONTEXT_REQUEST *Request);

/*++
Routine Description:
    KMDF entry point for a non-PnP driver.

    There is no EvtDeviceAdd on purpose: a WFP callout driver is not a function
    driver on a device stack, it attaches to an existing filtering engine. The
    agent (or the SCM) loads the service, DriverEntry creates one control device
    and registers the callouts, and unload is driven from the device cleanup
    callback.
--*/
NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    WDF_DRIVER_CONFIG config;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDFDEVICE device;
    CG_DEVICE_CTX *deviceCtx;

    WDF_DRIVER_CONFIG_INIT(&config, WDF_NO_EVENT_CALLBACK);
    config.DriverInitFlags |= WdfDriverInitNonPnpDriver;
    /* EvtDriverUnload must stay NULL: KMDF owns the unload, and touching the
     * driver object from an unload routine after WdfDriverCreate is illegal. */
    config.EvtDriverUnload = NULL;

    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.EvtCleanupCallback = CgEvtDriverCleanup;

    status = WdfDriverCreate(DriverObject, RegistryPath, &attributes, &config, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Best effort: a missing trace session must never block the firewall. */
    (VOID)CgLogInitialize();

    CgLogEvent(CgLogInfo, 4001, "cg.driver.loaded", "abi=1 driver=1.0");

    status = CgCreateControlDevice(WdfGetDriver(), &device);
    if (!NT_SUCCESS(status)) {
        CgLogEvent(CgLogError, 4030, "cg.control_device.failed", NULL);
        return status;
    }

    deviceCtx = CgGetDeviceCtx(device);

    /* Publish before registering: a filter left behind by a previous instance
     * can reach classifyFn as soon as the callout is live. */
    InterlockedExchangePointer((PVOID volatile *)&g_CgDeviceCtx, deviceCtx);

    status = CgRegisterCallouts(deviceCtx);
    if (!NT_SUCCESS(status)) {
        InterlockedExchangePointer((PVOID volatile *)&g_CgDeviceCtx, NULL);
        CgLogEvent(CgLogError, 4030, "cg.callout.register_failed", NULL);
        return status;
    }

    CgSetState(deviceCtx, CgStateReady);
    return STATUS_SUCCESS;
}

static VOID CgEvtDriverCleanup(_In_ WDFOBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    CgLogTerminate();
}

/*++
Routine Description:
    Creates the single control device the agent talks to, plus its IOCTL queue.

    Security: the DACL restricts the device to SYSTEM and Builtin\Administrators.
    A process that could open it could submit verdicts and thereby steer the
    firewall, so FILE_READ_ACCESS / FILE_WRITE_ACCESS on the IOCTLs is a second,
    independent gate.
--*/
static NTSTATUS CgCreateControlDevice(_In_ WDFDRIVER Driver, _Out_ WDFDEVICE *DeviceOut)
{
    DECLARE_CONST_UNICODE_STRING(sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    DECLARE_CONST_UNICODE_STRING(name, L"\\Device\\CrossGuardCallout");
    PWDFDEVICE_INIT deviceInit;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_FILEOBJECT_CONFIG fileConfig;
    WDF_IO_QUEUE_CONFIG queueConfig;
    WDFDEVICE device;
    NTSTATUS status;

    deviceInit = WdfControlDeviceInitAllocate(Driver, &sddl);
    if (deviceInit == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = WdfDeviceInitAssignName(deviceInit, &name);
    if (!NT_SUCCESS(status)) {
        WdfDeviceInitFree(deviceInit);
        return status;
    }

    WDF_FILEOBJECT_CONFIG_INIT(&fileConfig,
                               WDF_NO_EVENT_CALLBACK,
                               WDF_NO_EVENT_CALLBACK,
                               CgEvtFileCleanup);
    WdfDeviceInitSetFileObjectConfig(deviceInit, &fileConfig, WDF_NO_OBJECT_ATTRIBUTES);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, CG_DEVICE_CTX);
    attributes.EvtCleanupCallback = CgEvtDeviceCleanup;

    status = WdfDeviceCreate(&deviceInit, &attributes, &device);
    if (!NT_SUCCESS(status)) {
        /* WdfDeviceCreate does not consume deviceInit when it fails. */
        WdfDeviceInitFree(deviceInit);
        return status;
    }

    status = WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_CGCALLOUT, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = CgInitializeDeviceCtx(device, CgGetDeviceCtx(device));
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Parallel dispatch: a verdict IOCTL must never queue behind a status
     * query. The handlers synchronise through the context spin locks. */
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueConfig, WdfIoQueueDispatchParallel);
    queueConfig.EvtIoDeviceControl = CgEvtIoDeviceControl;

    status = WdfIoQueueCreate(device, &queueConfig, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    *DeviceOut = device;
    return STATUS_SUCCESS;
}

static NTSTATUS CgInitializeDeviceCtx(_In_ WDFDEVICE Device, _Inout_ CG_DEVICE_CTX *DeviceCtx)
{
    NTSTATUS status;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_WORKITEM_CONFIG workItemConfig;

    RtlZeroMemory(DeviceCtx, sizeof(*DeviceCtx));

    DeviceCtx->Device = Device;
    DeviceCtx->State = CgStateHalted;
    InitializeListHead(&DeviceCtx->ActiveList);
    InitializeListHead(&DeviceCtx->PendQueue);
    InitializeListHead(&DeviceCtx->AssocList);

    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = Device;

    /* Two locks, deliberately not one: the cache lock is taken from
     * CgVerdictCacheStore while CgSubmitVerdict already holds PendLock, so
     * sharing a single lock would self-deadlock. */
    status = WdfSpinLockCreate(&attributes, &DeviceCtx->PendLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = WdfSpinLockCreate(&attributes, &DeviceCtx->CacheLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_WORKITEM_CONFIG_INIT(&workItemConfig, CgPendWorker);
    /* The worker serialises itself through PendLock; automatic serialisation
     * would only add a second, conflicting queue. */
    workItemConfig.AutomaticSerialization = FALSE;

    status = WdfWorkItemCreate(&workItemConfig, &attributes, &DeviceCtx->PendWorker);
    return status;
}

/*++
Routine Description:
    Device cleanup: the mirror of CgCreateControlDevice. Runs at PASSIVE_LEVEL.
--*/
static VOID CgEvtDeviceCleanup(_In_ WDFOBJECT DeviceObject)
{
    CG_DEVICE_CTX *deviceCtx = CgGetDeviceCtx(DeviceObject);

    /* 1. Stop new work: classifyFn now fails closed, CgPendEnqueue refuses. */
    CgSetState(deviceCtx, CgStateHalted);
    InterlockedExchange(&deviceCtx->ShuttingDown, 1);
    InterlockedExchangePointer((PVOID volatile *)&g_CgDeviceCtx, NULL);

    /* 2. Release every flow context; FwpsCalloutUnregisterById0 cannot succeed
     *    while one is still associated. */
    (VOID)CgDrainFlowContexts(deviceCtx);

    /* 3. Unregister, retrying while WFP still reports STATUS_DEVICE_BUSY. */
    CgUnregisterCallouts(deviceCtx);

    /* 4. The worker may still be inside FwpsCompleteOperation0. */
    if (deviceCtx->PendWorker != NULL) {
        WdfWorkItemFlush(deviceCtx->PendWorker);
    }

    CgLogEvent(CgLogInfo, 4002, "cg.driver.unloaded", NULL);
}

static VOID CgEvtFileCleanup(_In_ WDFFILEOBJECT FileObject)
{
    UNREFERENCED_PARAMETER(FileObject);
    /* No per-handle state to release; outbound verdict IOCTLs are synchronous. */
}

/* ------------------------------------------------------------------------ */
/* Callout registration                                                     */
/* ------------------------------------------------------------------------ */

typedef struct _CG_LAYER_DESC {
    const GUID   *CalloutKey;
    UINT16        LayerId;      /* FWPS_LAYER_* */
    const wchar_t *Name;
} CG_LAYER_DESC;

static const CG_LAYER_DESC g_CgLayers[CG_LAYER_MAX] = {
    { &CG_CALLOUT_KEY_ALE_AUTH_CONNECT_V4,     FWPS_LAYER_ALE_AUTH_CONNECT_V4,     L"CrossGuard ALE_AUTH_CONNECT_V4" },
    { &CG_CALLOUT_KEY_ALE_AUTH_CONNECT_V6,     FWPS_LAYER_ALE_AUTH_CONNECT_V6,     L"CrossGuard ALE_AUTH_CONNECT_V6" },
    { &CG_CALLOUT_KEY_ALE_AUTH_RECV_ACCEPT_V4, FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V4, L"CrossGuard ALE_AUTH_RECV_ACCEPT_V4" },
    { &CG_CALLOUT_KEY_ALE_AUTH_RECV_ACCEPT_V6, FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V6, L"CrossGuard ALE_AUTH_RECV_ACCEPT_V6" }
};

static NTSTATUS CgEnsureSublayer(_In_ HANDLE Engine);
static NTSTATUS CgAddCalloutAndFilter(_In_ HANDLE Engine, _In_ UINT32 Index);

/*++
Routine Description:
    FwpsCalloutRegister3 for all four layers, then the BFE objects the callouts
    need in order to be referenced by a filter.

    flowDeleteFn is mandatory here: FwpsFlowAssociateContext0 fails with
    STATUS_INVALID_PARAMETER for a callout registered without one, and that
    association is the whole basis of the P0-1 invalidation gate.
--*/
NTSTATUS CgRegisterCallouts(_In_ CG_DEVICE_CTX *DeviceCtx)
{
    NTSTATUS status = STATUS_SUCCESS;
    UINT32 index;

    for (index = 0; index < CG_LAYER_MAX; index++) {
        FWPS_CALLOUT3 callout;

        RtlZeroMemory(&callout, sizeof(callout));
        callout.calloutKey   = *g_CgLayers[index].CalloutKey;
        callout.flags        = 0;
        callout.classifyFn   = CgClassifyFn;
        callout.notifyFn     = CgNotifyFn;
        callout.flowDeleteFn = CgFlowDeleteFn;

        status = FwpsCalloutRegister3(WdfDeviceWdmGetDeviceObject(DeviceCtx->Device),
                                      &callout,
                                      &DeviceCtx->CalloutIds[index]);
        if (!NT_SUCCESS(status)) {
            CgLogEvent(CgLogError, 4031, "cg.callout.register_failed", "FwpsCalloutRegister3");
            goto fail;
        }

        DeviceCtx->CalloutRegistered[index] = TRUE;
    }

    status = CgRegisterEngineObjects(DeviceCtx);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }

    return STATUS_SUCCESS;

fail:
    CgUnregisterCallouts(DeviceCtx);
    return status;
}

/*++
Routine Description:
    Adds our sublayer plus one terminating callout filter per layer.

    The filter matches everything on the layer, so the callout sees every first
    authorisation. FWP_EMPTY weight means WFP picks the terminating-filter
    weight automatically; an explicit weight is a Phase-1 policy decision.
--*/
static NTSTATUS CgRegisterEngineObjects(_In_ CG_DEVICE_CTX *DeviceCtx)
{
#ifdef RPC_C_AUTHN_WINNT
    const UINT32 authn = RPC_C_AUTHN_WINNT;
#else
    const UINT32 authn = 10;            /* RPC_C_AUTHN_WINNT */
#endif
    FWPM_SESSION0 session;
    NTSTATUS status;
    UINT32 index;

    RtlZeroMemory(&session, sizeof(session));
    /* DYNAMIC: every object this session creates disappears when the handle is
     * closed, which is exactly the unload semantics we want - no stale filters
     * left behind on a crashed agent. The handle stays open for the device's
     * lifetime and is closed in CgEvtDeviceCleanup. */
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;

    status = FwpmEngineOpen0(NULL, authn, NULL, &session, &DeviceCtx->EngineHandle);
    if (!NT_SUCCESS(status)) {
        CgLogEvent(CgLogError, 4032, "cg.callout.engine_open_failed", NULL);
        return status;
    }

    status = CgEnsureSublayer(DeviceCtx->EngineHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    for (index = 0; index < CG_LAYER_MAX; index++) {
        status = CgAddCalloutAndFilter(DeviceCtx->EngineHandle, index);
        if (!NT_SUCCESS(status)) {
            CgLogEvent(CgLogError, 4033, "cg.callout.filter_add_failed", NULL);
            return status;
        }
    }

    return STATUS_SUCCESS;
}

/*++
Routine Description:
    Creates our sublayer. STATUS_FWP_ALREADY_EXISTS is success: a previous
    instance may have left a persistent one behind.
--*/
static NTSTATUS CgEnsureSublayer(_In_ HANDLE Engine)
{
    FWPM_SUBLAYER0 sublayer;
    NTSTATUS status;

    RtlZeroMemory(&sublayer, sizeof(sublayer));
    sublayer.subLayerKey = CG_SUBLAYER_GUID;
    sublayer.displayData.name = L"CrossGuard";
    sublayer.displayData.description = L"CrossGuard WFP callout sublayer";
    sublayer.weight = 0x8000;              /* above the generic sublayers */

    status = FwpmSubLayerAdd0(Engine, &sublayer, NULL);
    if (status == STATUS_FWP_ALREADY_EXISTS) {
        status = STATUS_SUCCESS;
    }

    return status;
}

/*++
Routine Description:
    Adds the callout object (so filters can reference the key) and one
    terminating filter per layer. Both are created inside a transaction so a
    half-installed layer can never be left behind.

    The layer GUID is resolved through FwpmLayerGetById0 from the FWPS layer
    index, which keeps this file independent of the user-mode FWPM_LAYER_*
    symbols.
--*/
static NTSTATUS CgAddCalloutAndFilter(_In_ HANDLE Engine, _In_ UINT32 Index)
{
    FWPM_LAYER0 *layer = NULL;
    FWPM_CALLOUT0 callout;
    FWPM_FILTER0 filter;
    GUID layerKey;
    UINT64 filterId = 0;
    NTSTATUS status;
    BOOLEAN inTransaction = FALSE;

    status = FwpmLayerGetById0(Engine, g_CgLayers[Index].LayerId, &layer);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    layerKey = layer->layerKey;
    FwpmFreeMemory0((void **)&layer);

    status = FwpmTransactionBegin0(Engine, 0);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    inTransaction = TRUE;

    RtlZeroMemory(&callout, sizeof(callout));
    callout.calloutKey       = *g_CgLayers[Index].CalloutKey;
    callout.displayData.name = (wchar_t *)g_CgLayers[Index].Name;
    callout.applicableLayer  = layerKey;

    status = FwpmCalloutAdd0(Engine, &callout, NULL, NULL);
    if (status == STATUS_FWP_ALREADY_EXISTS) {
        status = STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(status)) {
        goto abort;
    }

    RtlZeroMemory(&filter, sizeof(filter));
    filter.displayData.name    = (wchar_t *)g_CgLayers[Index].Name;
    filter.layerKey            = layerKey;
    filter.subLayerKey         = CG_SUBLAYER_GUID;
    filter.action.type         = FWP_ACTION_CALLOUT_TERMINATING;
    filter.action.calloutKey   = *g_CgLayers[Index].CalloutKey;
    filter.weight.type         = FWP_EMPTY;   /* automatic terminating weight */
    filter.numFilterConditions = 0;           /* match the whole layer */
    filter.filterCondition     = NULL;

    status = FwpmFilterAdd0(Engine, &filter, NULL, &filterId);
    if (status == STATUS_FWP_ALREADY_EXISTS) {
        status = STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(status)) {
        goto abort;
    }

    status = FwpmTransactionCommit0(Engine);
    inTransaction = FALSE;
    return status;

abort:
    if (inTransaction) {
        (VOID)FwpmTransactionAbort0(Engine);
    }
    return status;
}

/* ------------------------------------------------------------------------ */
/* Teardown                                                                 */
/* ------------------------------------------------------------------------ */

/*++
Routine Description:
    Removes the BFE objects first (closing the DYNAMIC engine session deletes our
    sublayer, callout objects and filters), then unregisters each kernel callout.

    FwpsCalloutUnregisterById0 returns STATUS_DEVICE_BUSY while WFP still holds
    a flow context for the callout. CgDrainFlowContexts removed them
    synchronously, but the teardown of an asynchronously removed context can
    still be in flight, so unregistration is retried with a bounded budget and
    the failure is logged rather than ignored: a driver that unloads with a
    registered callout would leave WFP calling into freed code.
--*/
VOID CgUnregisterCallouts(_In_ CG_DEVICE_CTX *DeviceCtx)
{
    LARGE_INTEGER delay;
    UINT32 index;

    if (DeviceCtx->EngineHandle != NULL) {
        FwpmEngineClose0(DeviceCtx->EngineHandle);
        DeviceCtx->EngineHandle = NULL;
    }

    delay.QuadPart = -(LONGLONG)CG_UNREGISTER_DELAY_MS * 10000;

    for (index = 0; index < CG_LAYER_MAX; index++) {
        UINT32 attempt;

        if (DeviceCtx->CalloutRegistered[index] == FALSE) {
            continue;
        }

        for (attempt = 0; ; attempt++) {
            NTSTATUS status = FwpsCalloutUnregisterById0(DeviceCtx->CalloutIds[index]);

            if (NT_SUCCESS(status)) {
                DeviceCtx->CalloutRegistered[index] = FALSE;
                break;
            }

            if (status != STATUS_DEVICE_BUSY || attempt >= CG_UNREGISTER_RETRIES) {
                /* The flag stays set on purpose. Declaring the callout gone while
                 * WFP can still call into it is how an unload becomes a bugcheck,
                 * so the failure is reported through the status reply instead of
                 * being forgotten. */
                InterlockedExchange(&DeviceCtx->UnregisterFailed, 1);
                CgLogEvent(CgLogError, 4034, "cg.callout.unregister_failed", NULL);
                break;
            }

            /* Flow context teardown still in flight: yield and retry. */
            KeDelayExecutionThread(KernelMode, FALSE, &delay);
        }
    }
}

/*++
Routine Description:
    Removes every flow context this driver associated, so that
    FwpsCalloutUnregisterById0 can succeed.

    Two rules make this safe:
      - PendLock is never held across FwpsFlowRemoveContext0, because that call
        may re-enter CgFlowDeleteFn synchronously and CgFlowDeleteFn takes
        PendLock to unlink itself from AssocList;
      - the batch is bounded by CG_UNREGISTER_RETRIES so a pathological flow
        cannot hang unload forever.
--*/
NTSTATUS CgDrainFlowContexts(_In_ CG_DEVICE_CTX *DeviceCtx)
{
    LARGE_INTEGER delay;
    PLIST_ENTRY entry;
    UINT32 attempt;

    delay.QuadPart = -(LONGLONG)CG_UNREGISTER_DELAY_MS * 10000;

    /* Unblock the workers with a fail-closed verdict instead of letting each
     * flow sit out CG_DECISION_TIMEOUT_MS during unload. */
    WdfSpinLockAcquire(DeviceCtx->PendLock);
    for (entry = DeviceCtx->ActiveList.Flink;
         entry != &DeviceCtx->ActiveList;
         entry = entry->Flink) {
        CG_PEND_CTX *pendCtx = CONTAINING_RECORD(entry, CG_PEND_CTX, ActiveEntry);
        pendCtx->Verdict = CgVerdictBlock;
        KeSetEvent(&pendCtx->DecisionEvent, IO_NO_INCREMENT, FALSE);
    }
    WdfSpinLockRelease(DeviceCtx->PendLock);

    for (attempt = 0; attempt < CG_UNREGISTER_RETRIES; attempt++) {
        CG_PEND_CTX *pendCtx;
        UINT64 flowId;
        UINT16 layerId;
        UINT32 calloutId;

        WdfSpinLockAcquire(DeviceCtx->PendLock);
        if (IsListEmpty(&DeviceCtx->AssocList)) {
            WdfSpinLockRelease(DeviceCtx->PendLock);
            return STATUS_SUCCESS;
        }
        pendCtx    = CONTAINING_RECORD(DeviceCtx->AssocList.Flink, CG_PEND_CTX, AssocEntry);
        flowId     = pendCtx->FlowId;
        layerId    = pendCtx->LayerId;
        calloutId  = pendCtx->CalloutId;
        WdfSpinLockRelease(DeviceCtx->PendLock);

        /* CgFlowDeleteFn unlinks the entry; no local bookkeeping needed. */
        (VOID)FwpsFlowRemoveContext0(flowId, layerId, calloutId);

        KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }

    CgLogEvent(CgLogError, 4035, "cg.drain.incomplete", NULL);
    return STATUS_DEVICE_BUSY;
}

/* ------------------------------------------------------------------------ */
/* Control device                                                           */
/* ------------------------------------------------------------------------ */

static VOID CgHandleGetStatus(_In_ CG_DEVICE_CTX *DeviceCtx, _Inout_ CG_STATUS_REPLY *Reply)
{
    RtlZeroMemory(Reply, sizeof(*Reply));

    Reply->AbiVersion    = CG_ABI_VERSION;
    Reply->DriverVersion = CG_DRIVER_VERSION;
    Reply->State         = (UINT32)DeviceCtx->State;

    /* Counters are read with interlocked semantics but reported as a snapshot:
     * the agent only needs them to trend, not to be transactional. */
    Reply->Pending           = (UINT32)InterlockedCompareExchange(&DeviceCtx->PendingCount, 0, 0);
    Reply->Completed         = (UINT32)InterlockedCompareExchange(&DeviceCtx->CompletedCount, 0, 0);
    Reply->Suppressed        = (UINT32)InterlockedCompareExchange(&DeviceCtx->SuppressedCount, 0, 0);
    Reply->Timeouts          = (UINT32)InterlockedCompareExchange(&DeviceCtx->TimeoutCount, 0, 0);
    Reply->PendFailures      = (UINT32)InterlockedCompareExchange(&DeviceCtx->PendFailureCount, 0, 0);
    Reply->AssociateFailures = (UINT32)InterlockedCompareExchange(&DeviceCtx->AssociateFailureCount, 0, 0);
    Reply->OverflowDrops     = (UINT32)InterlockedCompareExchange(&DeviceCtx->OverflowCount, 0, 0);
    Reply->UnsupportedLayers = (UINT32)InterlockedCompareExchange(&DeviceCtx->UnsupportedLayerCount, 0, 0);
    Reply->UnregisterFailed  = (UINT32)InterlockedCompareExchange(&DeviceCtx->UnregisterFailed, 0, 0);
}

static NTSTATUS CgHandleSetContext(_In_ CG_DEVICE_CTX *DeviceCtx, _In_ const CG_CONTEXT_REQUEST *Request)
{
    NTSTATUS status;

    status = RtlStringCchCopyNA(DeviceCtx->AgentId, RTL_NUMBER_OF(DeviceCtx->AgentId),
                                Request->AgentId, RTL_NUMBER_OF(Request->AgentId) - 1);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = RtlStringCchCopyNA(DeviceCtx->PolicyName, RTL_NUMBER_OF(DeviceCtx->PolicyName),
                                Request->PolicyName, RTL_NUMBER_OF(Request->PolicyName) - 1);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* A new policy invalidates every cached verdict: they were decided under the
     * previous rule set and the cache is the only thing the fast path consults.
     * Keeping them until the TTL expires would let the old policy keep
     * permitting connections after the operator replaced it. */
    if (DeviceCtx->PolicyVersion != Request->Version) {
        CgVerdictCacheFlush(DeviceCtx);
    }
    DeviceCtx->PolicyVersion = Request->Version;
    CgLogEvent(CgLogInfo, 4040, "cg.context.updated", NULL);
    return STATUS_SUCCESS;
}

#ifdef CG_FAULT_INJECT
/*++
Routine Description:
    Test hook: terminates a flow through WFP rather than through the normal
    teardown, which is exactly the third-party RST case the P0-1 race is about.
    Expected observable: a Suppressed increment and no matching
    FwpsCompleteOperation0 in the ETW trace.
--*/
static NTSTATUS CgHandleTestAbortFlow(_In_ CG_DEVICE_CTX *DeviceCtx, _In_ const CG_VERDICT_REQUEST *Request)
{
    PLIST_ENTRY entry;
    UINT64 flowId = 0;
    UINT16 layerId = 0;
    UINT32 calloutId = 0;
    BOOLEAN found = FALSE;

    WdfSpinLockAcquire(DeviceCtx->PendLock);
    for (entry = DeviceCtx->AssocList.Flink;
         entry != &DeviceCtx->AssocList;
         entry = entry->Flink) {
        CG_PEND_CTX *pendCtx = CONTAINING_RECORD(entry, CG_PEND_CTX, AssocEntry);
        if (pendCtx->FlowId == Request->FlowId) {
            flowId = pendCtx->FlowId;
            layerId = pendCtx->LayerId;
            calloutId = pendCtx->CalloutId;
            found = TRUE;
            break;
        }
    }
    WdfSpinLockRelease(DeviceCtx->PendLock);

    if (found == FALSE) {
        return STATUS_NOT_FOUND;
    }

    return FwpsFlowRemoveContext0(flowId, layerId, calloutId);
}
#endif

VOID CgEvtIoDeviceControl(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength,
    _In_ ULONG IoControlCode)
{
    WDFDEVICE device = WdfIoQueueGetDevice(Queue);
    CG_DEVICE_CTX *deviceCtx = CgGetDeviceCtx(device);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    PVOID buffer = NULL;
    size_t bufferLength = 0;
    ULONG_PTR information = 0;

    UNREFERENCED_PARAMETER(OutputBufferLength);
    UNREFERENCED_PARAMETER(InputBufferLength);

    switch (IoControlCode) {

    case CG_IOCTL_GET_STATUS:
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(CG_STATUS_REPLY),
                                                &buffer, &bufferLength);
        if (NT_SUCCESS(status)) {
            CgHandleGetStatus(deviceCtx, (CG_STATUS_REPLY *)buffer);
            information = sizeof(CG_STATUS_REPLY);
        }
        break;

    case CG_IOCTL_GET_PENDING:
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(CG_PENDING_REPLY),
                                                &buffer, &bufferLength);
        if (NT_SUCCESS(status)) {
            CgReportPending(deviceCtx, (CG_PENDING_REPLY *)buffer);
            information = sizeof(CG_PENDING_REPLY);
        }
        break;

    case CG_IOCTL_SUBMIT_VERDICT: {
        CG_VERDICT_REQUEST *request;

        status = WdfRequestRetrieveInputBuffer(Request, sizeof(CG_VERDICT_REQUEST),
                                               &buffer, &bufferLength);
        if (!NT_SUCCESS(status)) {
            break;
        }

        request = (CG_VERDICT_REQUEST *)buffer;
        status = (CgSubmitVerdict(deviceCtx, request->FlowId, (CG_VERDICT)request->Action) > 0)
                     ? STATUS_SUCCESS
                     : STATUS_NOT_FOUND;
        break;
    }

    case CG_IOCTL_SET_CONTEXT: {
        CG_CONTEXT_REQUEST *request;

        status = WdfRequestRetrieveInputBuffer(Request, sizeof(CG_CONTEXT_REQUEST),
                                               &buffer, &bufferLength);
        if (!NT_SUCCESS(status)) {
            break;
        }

        status = CgHandleSetContext(deviceCtx, (CG_CONTEXT_REQUEST *)buffer);
        break;
    }

#ifdef CG_FAULT_INJECT
    case CG_IOCTL_TEST_ABORT_FLOW: {
        CG_VERDICT_REQUEST *request;

        status = WdfRequestRetrieveInputBuffer(Request, sizeof(CG_VERDICT_REQUEST),
                                               &buffer, &bufferLength);
        if (!NT_SUCCESS(status)) {
            break;
        }

        /* FlowId in, no verdict out: the caller asserts on the counters. */
        status = CgHandleTestAbortFlow(deviceCtx, (CG_VERDICT_REQUEST *)buffer);
        break;
    }
#endif

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    WdfRequestCompleteWithInformation(Request, status, information);
}
