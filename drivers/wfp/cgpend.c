/*++
Module Name: cgpend.c

Abstract:
    The pending-operation life cycle: FwpsPendOperation0, the flow context
    association, the flow-delete notification and the single completion choke
    point. Everything in this file exists to satisfy P0-1 (AI_CONTEXT.md 11.2):

        "Every FwpsPendOperation0 completion path must cooperate with
         FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN and use rundown protection to
         prevent FwpsCompleteOperation0 being called after the flow has been
         torn down."

    Why this cannot be delegated to WFP:
      FwpsCompleteOperation0 takes the completionContext that FwpsPendOperation0
      returned. When the underlying TCP endpoint is torn down by a third party
      (RST, endpoint close, TCP/IP abort), WFP frees the state behind that
      handle. completionContext is NOT invalidated and there is no API to test
      it. Calling FwpsCompleteOperation0 then dereferences freed memory, which
      is a 0x50/0xC2 bugcheck. flowDeleteFn is the only signal that arrives
      before that free, so it is the only usable invalidation point.

    Invariants (checked by the fault-injection suite, see docs/wfp-driver.md 5):
      I1  A pending operation is created only together with a flow context.
      I2  CgCompletePending is the only call site of FwpsCompleteOperation0.
      I3  CgFlowDeleteFn never blocks: no waits, no pool, no user mode.
      I4  PendCtx->Lock is never held across FwpsFlowRemoveContext0 (which can
          re-enter CgFlowDeleteFn synchronously).
      I5  No allocation is freed while either the association reference or the
          worker reference is outstanding.

--*/

#include "cgcallout.h"

/* Deliberately no alloc_text(PAGE,...) in this file: every routine below is
 * reachable from classifyFn or flowDeleteFn at IRQL <= DISPATCH_LEVEL, and a
 * page fault there is exactly the class of bug the P0 rules forbid. */

/* Test-only knobs, referenced only when CG_FAULT_INJECT is defined. */
#ifdef CG_FAULT_INJECT
ULONG CgFaultCompleteDelayUs = 0;
ULONG CgFaultDeleteDelayUs = 0;
#endif

static VOID CgProcessPendingEntry(_In_ CG_DEVICE_CTX *DeviceCtx, _Inout_ CG_PEND_CTX *PendCtx);

/*++
Routine Description:
    Allocates one pending context. Reference count starts at 1: the association
    reference, which is dropped by CgFlowDeleteFn (or by the caller when the
    association itself failed).
--*/
CG_PEND_CTX *CgPendCtxCreate(
    _In_ CG_DEVICE_CTX *DeviceCtx,
    _In_ const CG_FLOW_KEY *Key,
    _In_ UINT64 FlowId,
    _In_ UINT16 LayerId,
    _In_ UINT32 CalloutId)
{
    CG_PEND_CTX *pendCtx;

    /* NonPagedPoolNx: the context is touched from flowDeleteFn at
     * IRQL <= DISPATCH_LEVEL and must never be pageable. ExAllocatePool2 is not
     * used because it only exists from Windows 10 2004 onwards and the INF
     * claims support from 1809. */
#pragma warning(suppress: 4996)
    pendCtx = (CG_PEND_CTX *)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*pendCtx), CG_POOL_TAG);
    if (pendCtx == NULL) {
        return NULL;
    }

    RtlZeroMemory(pendCtx, sizeof(*pendCtx));
    KeInitializeSpinLock(&pendCtx->Lock);
    KeInitializeEvent(&pendCtx->DecisionEvent, NotificationEvent, FALSE);
    ExInitializeRundownProtection(&pendCtx->Rundown);

    pendCtx->State = CgPendStatePending;
    pendCtx->Verdict = CgVerdictUnknown;
    pendCtx->DeviceCtx = DeviceCtx;
    pendCtx->FlowId = FlowId;
    pendCtx->LayerId = LayerId;
    pendCtx->CalloutId = CalloutId;
    pendCtx->Key = *Key;
    /* Association reference + caller reference; see CG_PEND_CTX::RefCount. The
     * association reference is taken here, before the context is associated, so
     * flowDeleteFn can never free a context classifyFn still holds. */
    pendCtx->RefCount = 2;
    KeQuerySystemTimePrecise(&pendCtx->PendTime);

    return pendCtx;
}

VOID CgPendCtxReference(_In_ CG_PEND_CTX *PendCtx)
{
    InterlockedIncrement(&PendCtx->RefCount);
}

/*++
Routine Description:
    Completes the per-flow rundown exactly once. Called by the flow-delete path
    (normal case) and, for the never-associated failure path, by the final
    release.
--*/
VOID CgPendCtxRetire(_In_ CG_PEND_CTX *PendCtx)
{
    if (InterlockedExchange(&PendCtx->RundownCompleted, 1) == 0) {
        ExRundownCompleted(&PendCtx->Rundown);
    }
}

VOID CgPendCtxRelease(_In_ CG_PEND_CTX *PendCtx)
{
    LONG refs = InterlockedDecrement(&PendCtx->RefCount);

    if (refs == 0) {
        /* Both possible owners are gone, so no one can observe the rundown
         * object any more; retiring here covers the association-failure path,
         * where no flowDeleteFn will ever arrive. */
        CgPendCtxRetire(PendCtx);
        ExFreePoolWithTag(PendCtx, CG_POOL_TAG);
        return;
    }

    NT_ASSERT(refs > 0);
}

/*++
Routine Description:
    FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN0. MSDN: "The filter engine calls a
    callout's flowDeleteFn callout function when it terminates a data flow ...
    For example, this callout function will be called after an abrupt halt from
    RST, without classifyFn being called first."

    This is the invalidation point for completionContext. It must be safe at
    IRQL <= DISPATCH_LEVEL and must never block, because it runs inside the
    endpoint teardown that is already holding TCP/IP locks.

    The two halves of the P0-1 gate:
      - mark FlowDeleted under PendCtx->Lock, so a completion that has not yet
        entered its critical section will always observe the deletion;
      - complete the rundown, so any completion that has not yet acquired the
        rundown can never acquire it again.
--*/
VOID NTAPI CgFlowDeleteFn(
    _In_ UINT16 layerId,
    _In_ UINT32 calloutId,
    _In_ UINT64 flowContext)
{
    CG_PEND_CTX *pendCtx = (CG_PEND_CTX *)(ULONG_PTR)flowContext;
    CG_DEVICE_CTX *deviceCtx;
    KIRQL oldIrql;

    UNREFERENCED_PARAMETER(layerId);
    UNREFERENCED_PARAMETER(calloutId);

    if (pendCtx == NULL) {
        return;
    }

    deviceCtx = pendCtx->DeviceCtx;

#ifdef CG_FAULT_INJECT
    CgInjectDelayUs(CgFaultDeleteDelayUs);
#endif

    /* Unlink from the drain list first, under PendLock. Lock order is
     * PendLock -> PendCtx->Lock; no path in the driver takes them the other way
     * round, so this cannot deadlock. */
    if (deviceCtx != NULL) {
        WdfSpinLockAcquire(deviceCtx->PendLock);
        if (pendCtx->AssocLinked) {
            RemoveEntryList(&pendCtx->AssocEntry);
            pendCtx->AssocLinked = FALSE;
        }
        WdfSpinLockRelease(deviceCtx->PendLock);
    }

    KeAcquireSpinLock(&pendCtx->Lock, &oldIrql);
    pendCtx->FlowDeleted = TRUE;
    if (pendCtx->State == CgPendStatePending) {
        pendCtx->State = CgPendStateSuppressed;
    }
    KeReleaseSpinLock(&pendCtx->Lock, oldIrql);

    CgPendCtxRetire(pendCtx);

    /* Unblock the PASSIVE worker: there is no verdict left to wait for. */
    KeSetEvent(&pendCtx->DecisionEvent, IO_NO_INCREMENT, FALSE);

    /* Drop the association reference. The worker still holds its own
     * reference, so the memory stays valid until it has finished. */
    CgPendCtxRelease(pendCtx);
}

/*++
Routine Description:
    The single completion choke point (invariant I2). Safe to call from the
    PASSIVE worker and from the unload path; never call FwpsCompleteOperation0
    anywhere else.

    Caller must hold a reference on PendCtx for the duration of the call.
--*/
VOID CgCompletePending(
    _In_ CG_DEVICE_CTX *DeviceCtx,
    _In_ CG_PEND_CTX *PendCtx,
    _In_ CG_VERDICT Verdict)
{
    KIRQL oldIrql;
    HANDLE completionContext;
    UINT64 flowId;
    BOOLEAN completed = FALSE;
    BOOLEAN suppressed = FALSE;
    CHAR detail[96];

    flowId = PendCtx->FlowId;

    /* The engine re-authorises the connection as soon as the pend is completed.
     * The verdict must therefore be in the cache first, otherwise the
     * re-authorisation classify finds nothing, cannot pend again
     * (STATUS_FWP_CANNOT_PEND) and the connection stays blocked. */
    CgVerdictCacheStore(DeviceCtx, &PendCtx->Key, Verdict);

    RtlStringCchPrintfA(detail, RTL_NUMBER_OF(detail), "flow=%I64u layer=%u verdict=%u",
                        flowId, (UINT32)PendCtx->LayerId, (UINT32)Verdict);

#ifdef CG_FAULT_INJECT
    /* Widen the window between "decision made" and "complete issued" so the
     * injected teardown can be aimed at it. */
    CgInjectDelayUs(CgFaultCompleteDelayUs);
#endif

    /* Gate, first half. After the flow-delete path has completed the rundown
     * this acquire fails and FwpsCompleteOperation0 is never reached. */
    if (!ExAcquireRundownProtection(&PendCtx->Rundown)) {
        InterlockedIncrement(&DeviceCtx->SuppressedCount);
        CgLogEvent(CgLogWarning, 4102, "cg.pend.suppressed_after_flow_delete", detail);
        return;
    }

    completionContext = PendCtx->CompletionContext;

    /* Gate, second half. The same spin lock is taken by CgFlowDeleteFn, so a
     * deletion that arrives before this critical section is always observed;
     * a deletion that arrives during it waits until the completion has been
     * issued and then only releases resources (state is no longer Pending).
     * FwpsCompleteOperation0 is documented as IRQL <= DISPATCH_LEVEL, so
     * holding a spin lock across it is legal, and it never re-enters
     * CgFlowDeleteFn because the flow context is not removed here. */
    KeAcquireSpinLock(&PendCtx->Lock, &oldIrql);
    if (PendCtx->FlowDeleted == FALSE && PendCtx->State == CgPendStatePending) {
        PendCtx->State = CgPendStateCompleted;
        FwpsCompleteOperation0(completionContext, NULL);
        completed = TRUE;
    } else {
        PendCtx->State = CgPendStateSuppressed;
        suppressed = TRUE;
    }
    KeReleaseSpinLock(&PendCtx->Lock, oldIrql);

    ExReleaseRundownProtection(&PendCtx->Rundown);

    if (completed) {
        InterlockedIncrement(&DeviceCtx->CompletedCount);
        CgLogEvent(CgLogInfo, 4100, "cg.pend.completed", detail);
    } else if (suppressed) {
        InterlockedIncrement(&DeviceCtx->SuppressedCount);
        CgLogEvent(CgLogWarning, 4103, "cg.pend.suppressed_after_flow_delete", detail);
    }
}

/*++
Routine Description:
    Hands a pending operation to the PASSIVE worker (P0-2). Returns FALSE when
    the driver is shutting down; the caller must then drop the association
    reference and fail closed.

    The WorkerQueued flag is only cleared by the worker while it holds PendLock
    and has just seen an empty queue, so an enqueue racing with the worker's
    exit always either sets the flag or finds the queue non-empty. No wakeup is
    lost and WdfWorkItemEnqueue is never called twice for one queued item.
--*/
BOOLEAN CgPendEnqueue(_In_ CG_DEVICE_CTX *DeviceCtx, _In_ CG_PEND_CTX *PendCtx)
{
    BOOLEAN enqueueWorker = FALSE;

    WdfSpinLockAcquire(DeviceCtx->PendLock);

    if (DeviceCtx->ShuttingDown != 0) {
        WdfSpinLockRelease(DeviceCtx->PendLock);
        return FALSE;
    }

    if (DeviceCtx->PendingCount >= CG_MAX_PENDING) {
        /* Fail closed above the ceiling instead of queueing without bound: the
         * agent is either gone or too slow, and staying BLOCKed is the safe
         * side of the failure. */
        InterlockedIncrement(&DeviceCtx->OverflowCount);
        DeviceCtx->State = CgStateDegraded;
        WdfSpinLockRelease(DeviceCtx->PendLock);
        return FALSE;
    }

    CgPendCtxReference(PendCtx);          /* worker reference */
    InsertTailList(&DeviceCtx->ActiveList, &PendCtx->ActiveEntry);
    InsertTailList(&DeviceCtx->PendQueue, &PendCtx->QueueEntry);
    InsertTailList(&DeviceCtx->AssocList, &PendCtx->AssocEntry);
    PendCtx->AssocLinked = TRUE;
    InterlockedIncrement(&DeviceCtx->PendingCount);

    if (DeviceCtx->WorkerQueued == FALSE) {
        DeviceCtx->WorkerQueued = TRUE;
        enqueueWorker = TRUE;
    }

    WdfSpinLockRelease(DeviceCtx->PendLock);

    if (enqueueWorker) {
        WdfWorkItemEnqueue(DeviceCtx->PendWorker);
    }

    return TRUE;
}

/*++
Routine Description:
    Waits for a verdict with the fail-closed timeout. Runs only on the PASSIVE
    worker.
--*/
VOID CgPendWaitForVerdict(_In_ CG_DEVICE_CTX *DeviceCtx, _Inout_ CG_PEND_CTX *PendCtx)
{
    LARGE_INTEGER timeout;
    NTSTATUS status;
    CHAR detail[96];

    /* Negative value = relative interval, in 100 ns units. */
    timeout.QuadPart = -(LONGLONG)CG_DECISION_TIMEOUT_MS * 10000;

    status = KeWaitForSingleObject(&PendCtx->DecisionEvent,
                                   Executive,
                                   KernelMode,
                                   FALSE,
                                   &timeout);

    if (status == STATUS_TIMEOUT) {
        InterlockedIncrement(&DeviceCtx->TimeoutCount);
        RtlStringCchPrintfA(detail, RTL_NUMBER_OF(detail), "flow=%I64u layer=%u timeoutMs=%u",
                            PendCtx->FlowId, (UINT32)PendCtx->LayerId,
                            (UINT32)CG_DECISION_TIMEOUT_MS);
        CgLogEvent(CgLogError, 4105, "cg.pend.timeout_fail_closed", detail);
    }
}

/*++
Routine Description:
    Drains the pend queue. WDF work items always run at PASSIVE_LEVEL, which is
    what makes the verdict rendezvous legal (P0-2: no user-mode communication
    below PASSIVE_LEVEL, so nothing of this may ever move into CgClassifyFn).
--*/
VOID CgPendWorker(_In_ WDFWORKITEM WorkItem)
{
    CG_DEVICE_CTX *deviceCtx = CgGetDeviceCtx(WdfWorkItemGetParentObject(WorkItem));

    for (;;) {
        CG_PEND_CTX *pendCtx = NULL;

        WdfSpinLockAcquire(deviceCtx->PendLock);
        if (!IsListEmpty(&deviceCtx->PendQueue)) {
            LIST_ENTRY *entry = RemoveHeadList(&deviceCtx->PendQueue);
            pendCtx = CONTAINING_RECORD(entry, CG_PEND_CTX, QueueEntry);
        } else {
            /* Clearing the flag under the lock is what makes CgPendEnqueue
             * lossless: see the comment there. */
            deviceCtx->WorkerQueued = FALSE;
        }
        WdfSpinLockRelease(deviceCtx->PendLock);

        if (pendCtx == NULL) {
            break;
        }

        CgProcessPendingEntry(deviceCtx, pendCtx);
    }
}

/*++
Routine Description:
    Resolves the verdict for one pending operation and completes it. Always
    called with a worker reference held on PendCtx.
--*/
static VOID CgProcessPendingEntry(_In_ CG_DEVICE_CTX *DeviceCtx, _Inout_ CG_PEND_CTX *PendCtx)
{
    CG_VERDICT verdict;

    NT_ASSERT(KeGetCurrentIrql() == PASSIVE_LEVEL);

    verdict = PendCtx->Verdict;
    if (verdict == CgVerdictUnknown) {
        /* A verdict may already have been submitted by the agent before the
         * worker got here; the cache is the rendezvous, so check it first. */
        verdict = CgVerdictCacheLookup(DeviceCtx, &PendCtx->Key);
    }

    if (verdict == CgVerdictUnknown) {
        CgPendWaitForVerdict(DeviceCtx, PendCtx);
        verdict = CgVerdictCacheLookup(DeviceCtx, &PendCtx->Key);
    }

    if (verdict == CgVerdictUnknown) {
        /* Timeout or flow teardown: fail closed. Completing with anything other
         * than the cache path would re-authorise the connection with no
         * verdict at all. */
        verdict = CgVerdictBlock;
    }

    CgCompletePending(DeviceCtx, PendCtx, verdict);

    WdfSpinLockAcquire(DeviceCtx->PendLock);
    RemoveEntryList(&PendCtx->ActiveEntry);
    InterlockedDecrement(&DeviceCtx->PendingCount);
    WdfSpinLockRelease(DeviceCtx->PendLock);

    CgPendCtxRelease(PendCtx);            /* worker reference */
}
