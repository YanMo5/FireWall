/*++
Module Name: cglog.c

Abstract:
    Observability for the callout driver: kernel ETW provider
    (CG_ETW_PROVIDER_GUID, "CrossGuard-WFP-Callout") plus a Windows event-log
    record for hard failures. The JSON payload uses exactly the field names the
    Linux Go agent already emits, so a single log pipeline can parse both:

        {"event":"cg.pend.timeout_fail_closed","level":"error","code":4105,
         "detail":"flow=... layer=... timeoutMs=500"}

    IRQL contract: CgLogEvent may be called from DISPATCH_LEVEL (classifyFn's
    failure paths). EtwWrite and the event log are not usable there, so
    DISPATCH_LEVEL records go into a fixed-size ring and are drained by the next
    PASSIVE_LEVEL call. The ring is bounded and lock protected; an overflow
    drops the record and bumps a counter rather than allocating. Losing a log
    line never changes a verdict.

--*/

#include "cgcallout.h"
#include <evntrace.h>
#include <evntprov.h>

/* Error-log codes: the driver-specific range. Numeric values are stable across
 * releases; the ETW "code" field carries the fine-grained detail. */
#ifndef IO_ERR_INTERNAL_ERROR
#define IO_ERR_INTERNAL_ERROR 0x000B
#endif

#define CG_LOG_RING_SIZE 32u
#define CG_LOG_EVENT_MAX 48u

typedef struct _CG_LOG_RECORD {
    LARGE_INTEGER  Time;
    UINT32         Code;
    CG_LOG_LEVEL   Level;
    CHAR           Event[CG_LOG_EVENT_MAX];
    CHAR           Detail[CG_JSON_MAX];
} CG_LOG_RECORD;

static REGHANDLE       g_CgLogHandle = 0;
static KSPIN_LOCK      g_CgLogLock;
static CG_LOG_RECORD   g_CgLogRing[CG_LOG_RING_SIZE];
static volatile LONG   g_CgLogHead = 0;
static volatile LONG   g_CgLogDropped = 0;

static VOID CgLogWrite(_In_ CG_LOG_RECORD *Record);

/*++
Routine Description:
    Busy-waits for Microseconds. Test builds only (CG_FAULT_INJECT); the callers
    are already inside a window that must not be preempted. KeStallExecution-
    Processor itself demands IRQL <= DISPATCH_LEVEL, which all callers satisfy.
--*/
VOID CgInjectDelayUs(_In_ ULONG Microseconds)
{
    if (Microseconds != 0) {
        KeStallExecutionProcessor(Microseconds);
    }
}

NTSTATUS CgLogInitialize(VOID)
{
    NTSTATUS status;

    KeInitializeSpinLock(&g_CgLogLock);
    RtlZeroMemory(g_CgLogRing, sizeof(g_CgLogRing));

    /* EtwRegister requires PASSIVE_LEVEL: DriverEntry only. */
    status = EtwRegister(&CG_ETW_PROVIDER_GUID, NULL, NULL, &g_CgLogHandle);
    if (!NT_SUCCESS(status)) {
        g_CgLogHandle = 0;
    }

    return status;
}

VOID CgLogTerminate(VOID)
{
    if (g_CgLogHandle != 0) {
        EtwUnregister(g_CgLogHandle);
        g_CgLogHandle = 0;
    }
}

/* EntrySize of IoAllocateErrorLogEntry is a UCHAR, so the whole packet is
 * capped at 255 bytes; the JSON is truncated to fit rather than allocating. */
#define CG_ERRORLOG_MAX 255u

static VOID CgLogWriteEventLog(_In_ const CHAR *Json, _In_ SIZE_T Length)
{
    CG_DEVICE_CTX *deviceCtx = CgGlobalDeviceCtx();
    PIO_ERROR_LOG_PACKET packet;
    SIZE_T dumpSize;

    if (deviceCtx == NULL) {
        return;
    }

    dumpSize = CG_ERRORLOG_MAX - sizeof(IO_ERROR_LOG_PACKET);
    if (Length < dumpSize) {
        dumpSize = Length;
    }

    packet = (PIO_ERROR_LOG_PACKET)IoAllocateErrorLogEntry(
        WdfDeviceWdmGetDeviceObject(deviceCtx->Device),
        (UCHAR)(sizeof(IO_ERROR_LOG_PACKET) + dumpSize));
    if (packet == NULL) {
        return;
    }

    packet->ErrorCode         = IO_ERR_INTERNAL_ERROR;
    packet->FinalStatus       = STATUS_UNSUCCESSFUL;
    packet->MajorFunctionCode = IRP_MJ_CREATE;
    packet->DumpDataSize      = (USHORT)dumpSize;
    RtlCopyMemory(packet->DumpData, Json, dumpSize);
    /* The JSON is truncated mid-string at worst; the ETW copy is complete. */

    IoWriteErrorLogEntry(packet);
}

/*++
Routine Description:
    Emits one record: JSON to ETW, and (for errors) the same JSON as error-log
    dump data. Must run at IRQL <= APC_LEVEL.
--*/
static VOID CgLogWrite(_In_ CG_LOG_RECORD *Record)
{
    CHAR json[CG_LOG_EVENT_MAX + CG_JSON_MAX + 64];
    const CHAR *level;
    EVENT_DESCRIPTOR descriptor;
    EVENT_DATA_DESCRIPTOR data;
    SIZE_T length = 0;
    UCHAR etwLevel;

    switch (Record->Level) {
    case CgLogWarning: level = "warn";  etwLevel = TRACE_LEVEL_WARNING;     break;
    case CgLogError:   level = "error"; etwLevel = TRACE_LEVEL_ERROR;       break;
    default:           level = "info";  etwLevel = TRACE_LEVEL_INFORMATION; break;
    }

    (VOID)RtlStringCchPrintfA(json, RTL_NUMBER_OF(json),
                              "{\"event\":\"%s\",\"level\":\"%s\",\"code\":%u,\"detail\":\"%s\"}",
                              Record->Event, level, Record->Code, Record->Detail);
    (VOID)RtlStringCchLengthA(json, RTL_NUMBER_OF(json), &length);

    if (g_CgLogHandle != 0) {
        /* Id = the numeric code, so an ETW consumer can filter on it without a
         * manifest round-trip; the payload is the JSON above. */
        EventDescCreate(&descriptor, Record->Code, 0, 0, etwLevel, 0, 0, 0);
        EventDataDescCreate(&data, json, (ULONG)(length + 1));
        (VOID)EtwWrite(g_CgLogHandle, &descriptor, NULL, 1, &data);
    }

    if (Record->Level == CgLogError && KeGetCurrentIrql() == PASSIVE_LEVEL) {
        CgLogWriteEventLog(json, length);
    }
}

/*++
Routine Description:
    Moves one deferred record out of the ring. Records are copied under the
    spin lock and written after it is released, so a DISPATCH_LEVEL writer can
    never tear a record that is being emitted.
--*/
static VOID CgLogDrainRing(VOID)
{
    for (;;) {
        CG_LOG_RECORD record;
        KIRQL irql;
        LONG i;
        BOOLEAN have = FALSE;

        KeAcquireSpinLock(&g_CgLogLock, &irql);
        if (g_CgLogHead > 0) {
            record = g_CgLogRing[0];
            for (i = 1; i < g_CgLogHead; i++) {
                g_CgLogRing[i - 1] = g_CgLogRing[i];
            }
            g_CgLogHead--;
            have = TRUE;
        }
        KeReleaseSpinLock(&g_CgLogLock, irql);

        if (have == FALSE) {
            break;
        }

        CgLogWrite(&record);
    }
}

static VOID CgLogEnqueue(_In_ const CG_LOG_RECORD *Record)
{
    KIRQL irql;

    KeAcquireSpinLock(&g_CgLogLock, &irql);
    if (g_CgLogHead >= (LONG)CG_LOG_RING_SIZE) {
        /* Bounded by design: never allocate from the data path. */
        InterlockedIncrement(&g_CgLogDropped);
    } else {
        g_CgLogRing[g_CgLogHead] = *Record;
        g_CgLogHead++;
    }
    KeReleaseSpinLock(&g_CgLogLock, irql);
}

/*++
Routine Description:
    The only logging entry point used by the rest of the driver.

    Safe at any IRQL <= DISPATCH_LEVEL. Above PASSIVE_LEVEL the record is queued
    and emitted by the next PASSIVE_LEVEL call (the pend worker or an IOCTL),
    which is what keeps classifyFn free of anything that can block.
--*/
VOID CgLogEvent(
    _In_ CG_LOG_LEVEL Level,
    _In_ UINT32 Code,
    _In_z_ const CHAR *Event,
    _In_opt_z_ const CHAR *Detail)
{
    CG_LOG_RECORD record;

    RtlZeroMemory(&record, sizeof(record));
    KeQuerySystemTimePrecise(&record.Time);
    record.Code = Code;
    record.Level = Level;

    (VOID)RtlStringCchCopyNA(record.Event, RTL_NUMBER_OF(record.Event),
                             Event, RTL_NUMBER_OF(record.Event) - 1);
    if (Detail != NULL) {
        (VOID)RtlStringCchCopyNA(record.Detail, RTL_NUMBER_OF(record.Detail),
                                 Detail, RTL_NUMBER_OF(record.Detail) - 1);
    }

    if (KeGetCurrentIrql() > APC_LEVEL) {
        CgLogEnqueue(&record);
        return;
    }

    /* Cheap ordering trick: flush what the data path deferred first, so the
     * trace reads in the order the events happened. */
    CgLogDrainRing();
    CgLogWrite(&record);
}
