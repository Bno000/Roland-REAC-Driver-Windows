/*
 * ndisapi_reac.c  (v2)
 *
 * Drop-in replacement for Roland's ndisapi.dll (WinpkFilter 3.0.8.1 + Roland
 * SetPacketSignalRate) so that REAC.dll runs on the current NT Kernel
 * "Windows Packet Filter" driver (\\.\NDISRD, 3.6.x).
 *
 * Implements exactly the 13 CNdisApi members REAC.dll imports, with the
 * MSVC-mangled names REAC.dll links against (see ndisapi_x86.def /
 * ndisapi_x64.def). One source builds the 32-bit and the 64-bit DLL.
 *
 * Translations:
 *   - Device name: REAC asks for "RDEANDIS"; we open "\\.\NDISRD".
 *   - INTERMEDIATE_BUFFER: REAC (3.0.8 headers) has frame data at +0x14 (x86)
 *     or +0x1C (x64); the 3.6 driver uses +0x34. Packets are copied across.
 *   - WOW64: the 32-bit build widens handles/pointers to the 64-bit
 *     structures the x64 driver expects.
 *   - Device handle is opened for overlapped I/O, exactly like Roland's DLL,
 *     so REAC's threads can be in the driver concurrently.
 *   - SetPacketSignalRate (Roland IOCTL 0x830030C0, not in the stock driver)
 *     is emulated: a pump thread per adapter moves frames from the driver
 *     into a ring buffer and wakes REAC once every N frames, as rdeandis.sys
 *     did. Disable with environment variable REAC_NDISAPI_SIGNALRATE=0.
 *
 * Diagnostics: OutputDebugString lines prefixed "[reac-ndisapi]" (DebugView,
 * Capture Win32). Set REAC_NDISAPI_TRACE=1 for per-call tracing.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SHIM_VERSION "2.0"

#ifdef _WIN64
#  define MEMBER
#  define SHIM_ARCH "x64"
#else
#  define MEMBER __attribute__((thiscall))
#  define SHIM_ARCH "x86"
#endif

/* ------------------------------------------------------------------ */
/* IOCTLs (unchanged between 3.0.8 and 3.6.x)                          */
/* ------------------------------------------------------------------ */
#define IOCTL_NDISRD_GET_TCPIP_INTERFACES    0x830020C4
#define IOCTL_NDISRD_SEND_PACKET_TO_ADAPTER  0x830020C8
#define IOCTL_NDISRD_SEND_PACKET_TO_MSTCP    0x830020CC
#define IOCTL_NDISRD_READ_PACKET             0x830020D0
#define IOCTL_NDISRD_SET_ADAPTER_MODE        0x830020D4
#define IOCTL_NDISRD_FLUSH_ADAPTER_QUEUE     0x830020D8
#define IOCTL_NDISRD_SET_EVENT               0x830020DC
#define IOCTL_NDISRD_NDIS_SET_REQUEST        0x830020E0
#define IOCTL_NDISRD_NDIS_GET_REQUEST        0x830020E4

#define OID_GEN_CURRENT_PACKET_FILTER        0x0001010E

#define ADAPTER_NAME_SIZE   256
#define ADAPTER_LIST_SIZE   32
#define ETHER_ADDR_LENGTH   6
#define REAC_MAX_FRAME      1514
#define DRV_MAX_FRAME       9014

#define RING_FRAMES         4096    /* per adapter, ~1 s of REAC traffic */

#pragma pack(push, 1)

/* ---- REAC.dll side: WinpkFilter 3.0.8.1 layouts, native pointer size ---- */
typedef struct {
    LIST_ENTRY m_qLink;
    DWORD      m_dwDeviceFlags;
    DWORD      m_Length;
    DWORD      m_Flags;
    UCHAR      m_IBuffer[REAC_MAX_FRAME];
} R_INTERMEDIATE_BUFFER;

typedef struct {
    HANDLE                 hAdapterHandle;
    R_INTERMEDIATE_BUFFER *EthPacket;
} R_ETH_REQUEST;

typedef struct {
    HANDLE hAdapterHandle;
    DWORD  dwFlags;
} R_ADAPTER_MODE;

typedef struct {
    DWORD          m_nAdapterCount;
    unsigned char  m_szAdapterNameList[ADAPTER_LIST_SIZE][ADAPTER_NAME_SIZE];
    HANDLE         m_nAdapterHandle[ADAPTER_LIST_SIZE];
    unsigned int   m_nAdapterMediumList[ADAPTER_LIST_SIZE];
    unsigned char  m_czCurrentAddress[ADAPTER_LIST_SIZE][ETHER_ADDR_LENGTH];
    unsigned short m_usMTU[ADAPTER_LIST_SIZE];
} R_TCP_AdapterList;

/* ---- Driver side: 3.6.x x64 kernel layouts (also what WOW64 must send) ---- */
typedef struct {
    ULONGLONG m_qLink[2];
    DWORD     m_dwDeviceFlags;
    DWORD     m_Length;
    DWORD     m_Flags;
    DWORD     m_8021q;
    DWORD     m_FilterID;
    DWORD     m_Reserved[4];
    UCHAR     m_IBuffer[DRV_MAX_FRAME];
} K_INTERMEDIATE_BUFFER;

typedef struct {
    ULONGLONG hAdapterHandle;
    ULONGLONG EthPacket;
} K_ETH_REQUEST;

typedef struct {
    ULONGLONG hAdapterHandle;
    DWORD     dwFlags;
} K_ADAPTER_MODE;

typedef struct {
    ULONGLONG hAdapterHandle;
    ULONGLONG hEvent;
} K_ADAPTER_EVENT;

typedef struct {
    ULONGLONG hAdapterHandle;
    DWORD     Oid;
    DWORD     Length;
    DWORD     Data;
} K_PACKET_OID_DATA_DWORD;

typedef struct {
    DWORD          m_nAdapterCount;
    unsigned char  m_szAdapterNameList[ADAPTER_LIST_SIZE][ADAPTER_NAME_SIZE];
    ULONGLONG      m_nAdapterHandle[ADAPTER_LIST_SIZE];
    unsigned int   m_nAdapterMediumList[ADAPTER_LIST_SIZE];
    unsigned char  m_czCurrentAddress[ADAPTER_LIST_SIZE][ETHER_ADDR_LENGTH];
    unsigned short m_usMTU[ADAPTER_LIST_SIZE];
} K_TCP_AdapterList;

#pragma pack(pop)

_Static_assert(offsetof(K_INTERMEDIATE_BUFFER, m_IBuffer) == 0x34, "3.6 IB");
_Static_assert(sizeof(K_ETH_REQUEST) == 0x10, "ETH_REQUEST_WOW64");
_Static_assert(sizeof(K_ADAPTER_MODE) == 0x0C, "ADAPTER_MODE_WOW64");
_Static_assert(sizeof(K_ADAPTER_EVENT) == 0x10, "ADAPTER_EVENT_WOW64");
_Static_assert(sizeof(K_TCP_AdapterList) == 0x2284, "TCP_AdapterList_WOW64");
#ifdef _WIN64
_Static_assert(offsetof(R_INTERMEDIATE_BUFFER, m_IBuffer) == 0x1C, "3.0.8 x64 IB");
#else
_Static_assert(offsetof(R_INTERMEDIATE_BUFFER, m_IBuffer) == 0x14, "3.0.8 x86 IB");
_Static_assert(offsetof(R_TCP_AdapterList, m_nAdapterHandle) == 0x2004, "x86 list");
_Static_assert(offsetof(R_TCP_AdapterList, m_nAdapterMediumList) == 0x2084, "x86 list");
_Static_assert(offsetof(R_TCP_AdapterList, m_czCurrentAddress) == 0x2104, "x86 list");
_Static_assert(offsetof(R_TCP_AdapterList, m_usMTU) == 0x21C4, "x86 list");
#endif

/* ------------------------------------------------------------------ */
/* State                                                               */
/* ------------------------------------------------------------------ */
typedef struct {
    DWORD dev, len, flags;
    UCHAR data[REAC_MAX_FRAME];
} FRAME;

struct SHIM;

/* Per-adapter signal-rate emulation */
typedef struct {
    struct SHIM     *owner;
    int              slot;            /* 0..31 */
    CRITICAL_SECTION cs;
    FRAME           *ring;            /* RING_FRAMES entries, allocated on demand */
    DWORD            head, count;     /* ring read index, frames held */
    DWORD            rate, pending;   /* signal every 'rate' frames (0 = every frame) */
    DWORD            dropped;
    HANDLE           hReacEvent;      /* REAC's event (duplicated) */
    HANDLE           hDrvEvent;       /* auto-reset, registered with the driver */
    HANDLE           hStop;
    HANDLE           hThread;
    volatile LONG    active;
} PUMP;

typedef struct {
    PUMP pump[ADAPTER_LIST_SIZE];
} CTX;

/* Lives inside REAC's CNdisApi slot (0x2344 bytes on x86); offset 0 = vtable. */
typedef struct SHIM {
    const void *const *vtbl;
    HANDLE     hDevice;
    BOOL       bLoaded;
    SRWLOCK    lock;
    ULONGLONG  handle64[ADAPTER_LIST_SIZE];
    CTX       *ctx;
} SHIM;

#ifndef _WIN64
_Static_assert(sizeof(SHIM) <= 0x2344, "must fit REAC's CNdisApi slot");
#endif

static BOOL g_trace;
static BOOL g_emulate = TRUE;

/* ------------------------------------------------------------------ */
/* Diagnostics                                                         */
/* ------------------------------------------------------------------ */
static void dbg(const char *fmt, ...)
{
    char buf[320];
    int n = snprintf(buf, sizeof buf, "[reac-ndisapi] [tid %lu] ", GetCurrentThreadId());
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf + n, sizeof buf - n, fmt, ap);
    va_end(ap);
    OutputDebugStringA(buf);
}
#define TRACE(...) do { if (g_trace) dbg(__VA_ARGS__); } while (0)

static volatile LONG c_rx_ok, c_rx_empty, c_rx_err, c_reac, c_tx_ok, c_tx_err;
static volatile LONG c_wakes, c_pumped, c_drop;
static volatile LONG c_last_err;
static volatile LONG t_last;

static void stats_tick(void)
{
    LONG now = (LONG)GetTickCount();
    LONG last = t_last;
    if ((LONG)(now - last) < 1000) return;
    if (InterlockedCompareExchange(&t_last, now, last) != last) return;
    dbg("rx %ld/s (REAC bcast %ld/s), REAC wakes %ld/s, empty %ld/s, pumped %ld/s, "
        "ring drops %ld/s, rx err %ld/s, tx %ld/s, tx err %ld/s, last err %ld\n",
        InterlockedExchange(&c_rx_ok, 0), InterlockedExchange(&c_reac, 0),
        InterlockedExchange(&c_wakes, 0), InterlockedExchange(&c_rx_empty, 0),
        InterlockedExchange(&c_pumped, 0), InterlockedExchange(&c_drop, 0),
        InterlockedExchange(&c_rx_err, 0),
        InterlockedExchange(&c_tx_ok, 0), InterlockedExchange(&c_tx_err, 0),
        c_last_err);
}

/* ------------------------------------------------------------------ */
/* Overlapped IOCTL, synchronous to the caller (one event per thread)  */
/* ------------------------------------------------------------------ */
static DWORD g_tlsEvent = TLS_OUT_OF_INDEXES;

static HANDLE thread_event(void)
{
    HANDLE h = (HANDLE)TlsGetValue(g_tlsEvent);
    if (!h) {
        h = CreateEventA(NULL, TRUE, FALSE, NULL);
        TlsSetValue(g_tlsEvent, h);
    }
    return h;
}

static BOOL ioctl(SHIM *s, DWORD code, void *in, DWORD inLen, void *out, DWORD outLen)
{
    if (!s->bLoaded) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }

    ULONGLONG t0 = GetTickCount64();
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = thread_event();
    DWORD br = 0;
    BOOL ok = DeviceIoControl(s->hDevice, code, in, inLen, out, outLen, &br, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING)
        ok = GetOverlappedResult(s->hDevice, &ov, &br, TRUE);
    DWORD err = ok ? 0 : GetLastError();
    if (!ok) c_last_err = (LONG)err;

    ULONGLONG dt = GetTickCount64() - t0;
    if (dt > 100) dbg("SLOW IOCTL 0x%08lx took %llu ms (ok %d)\n", code, dt, ok);

    SetLastError(err);
    return ok;
}

/* REAC handle (1..32) -> driver 64-bit handle. 0 stays 0. */
static BOOL to64(SHIM *s, HANDLE h, ULONGLONG *out)
{
    ULONG_PTR idx = (ULONG_PTR)h;
    *out = 0;
    if (idx == 0) return TRUE;
    if (idx > ADAPTER_LIST_SIZE) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    AcquireSRWLockShared(&s->lock);
    *out = s->handle64[idx - 1];
    ReleaseSRWLockShared(&s->lock);
    if (*out == 0) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    return TRUE;
}

static int slot_of(HANDLE h)
{
    ULONG_PTR idx = (ULONG_PTR)h;
    return (idx >= 1 && idx <= ADAPTER_LIST_SIZE) ? (int)idx - 1 : -1;
}

static BOOL refresh_adapters(SHIM *s, K_TCP_AdapterList *k)
{
    memset(k, 0, sizeof *k);
    if (!ioctl(s, IOCTL_NDISRD_GET_TCPIP_INTERFACES, k, sizeof *k, k, sizeof *k))
        return FALSE;
    if (k->m_nAdapterCount > ADAPTER_LIST_SIZE) k->m_nAdapterCount = ADAPTER_LIST_SIZE;
    AcquireSRWLockExclusive(&s->lock);
    for (DWORD i = 0; i < ADAPTER_LIST_SIZE; i++)
        s->handle64[i] = (i < k->m_nAdapterCount) ? k->m_nAdapterHandle[i] : 0;
    ReleaseSRWLockExclusive(&s->lock);
    return TRUE;
}

static BOOL oid_dword(SHIM *s, HANDLE h, BOOL set, DWORD oid, DWORD *val)
{
    K_PACKET_OID_DATA_DWORD r;
    memset(&r, 0, sizeof r);
    if (!to64(s, h, &r.hAdapterHandle)) return FALSE;
    r.Oid = oid;
    r.Length = sizeof(DWORD);
    r.Data = set ? *val : 0;
    if (!ioctl(s, set ? IOCTL_NDISRD_NDIS_SET_REQUEST : IOCTL_NDISRD_NDIS_GET_REQUEST,
               &r, sizeof r, &r, sizeof r))
        return FALSE;
    if (!set) *val = r.Data;
    return TRUE;
}

static BOOL set_driver_event(SHIM *s, ULONGLONG h64, HANDLE ev)
{
    K_ADAPTER_EVENT k;
    k.hAdapterHandle = h64;
    k.hEvent = (ULONGLONG)(ULONG_PTR)ev;
    return ioctl(s, IOCTL_NDISRD_SET_EVENT, &k, sizeof k, NULL, 0);
}

/* Read one frame from the driver. Returns FALSE when the queue is empty. */
static BOOL drv_read(SHIM *s, ULONGLONG h64, K_INTERMEDIATE_BUFFER *kb)
{
    K_ETH_REQUEST r;
    r.hAdapterHandle = h64;
    r.EthPacket = (ULONGLONG)(ULONG_PTR)kb;
    return ioctl(s, IOCTL_NDISRD_READ_PACKET, &r, sizeof r, &r, sizeof r);
}

static void count_reac(const UCHAR *f, DWORD len)
{
    if (len >= 14 && memcmp(f, "\xFF\xFF\xFF\xFF\xFF\xFF", 6) == 0 &&
        f[12] == 0x88 && f[13] == 0x19)
        InterlockedIncrement(&c_reac);
}

/* ------------------------------------------------------------------ */
/* Signal-rate emulation                                               */
/* ------------------------------------------------------------------ */
static DWORD WINAPI pump_thread(LPVOID arg)
{
    PUMP *p = (PUMP *)arg;
    SHIM *s = p->owner;
    HANDLE waits[2] = { p->hStop, p->hDrvEvent };
    K_INTERMEDIATE_BUFFER *kb = (K_INTERMEDIATE_BUFFER *)malloc(sizeof *kb);
    if (!kb) return 1;

    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    dbg("pump for adapter %d started (rate %lu)\n", p->slot + 1, p->rate);

    for (;;) {
        DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (w != WAIT_OBJECT_0 + 1) break;

        ULONGLONG h64;
        AcquireSRWLockShared(&s->lock);
        h64 = s->handle64[p->slot];
        ReleaseSRWLockShared(&s->lock);
        if (!h64) continue;

        DWORD n = 0;
        while (n < 1024 && drv_read(s, h64, kb)) {
            if (kb->m_Length > REAC_MAX_FRAME) { InterlockedIncrement(&c_rx_err); continue; }
            EnterCriticalSection(&p->cs);
            if (p->count < RING_FRAMES) {
                FRAME *f = &p->ring[(p->head + p->count) % RING_FRAMES];
                f->dev = kb->m_dwDeviceFlags;
                f->len = kb->m_Length;
                f->flags = kb->m_Flags;
                memcpy(f->data, kb->m_IBuffer, kb->m_Length);
                p->count++;
            } else {
                p->dropped++;
                InterlockedIncrement(&c_drop);
            }
            LeaveCriticalSection(&p->cs);
            n++;
        }
        if (!n) continue;
        InterlockedExchangeAdd(&c_pumped, (LONG)n);

        BOOL fire = FALSE;
        EnterCriticalSection(&p->cs);
        p->pending += n;
        if (p->rate == 0 || p->pending >= p->rate) {
            if (p->rate) p->pending %= p->rate; else p->pending = 0;
            fire = TRUE;
        }
        HANDLE ev = p->hReacEvent;
        LeaveCriticalSection(&p->cs);
        if (fire && ev) { SetEvent(ev); InterlockedIncrement(&c_wakes); }
    }

    free(kb);
    dbg("pump for adapter %d stopped\n", p->slot + 1);
    return 0;
}

static CTX *ctx_get(SHIM *s)
{
    if (!s->ctx) {
        CTX *c = (CTX *)calloc(1, sizeof *c);
        if (!c) return NULL;
        for (int i = 0; i < ADAPTER_LIST_SIZE; i++) {
            c->pump[i].owner = s;
            c->pump[i].slot = i;
            InitializeCriticalSection(&c->pump[i].cs);
        }
        if (InterlockedCompareExchangePointer((PVOID *)&s->ctx, c, NULL) != NULL) {
            for (int i = 0; i < ADAPTER_LIST_SIZE; i++) DeleteCriticalSection(&c->pump[i].cs);
            free(c);
        }
    }
    return s->ctx;
}

static void pump_stop(PUMP *p)
{
    if (!p->active) return;
    SetEvent(p->hStop);
    WaitForSingleObject(p->hThread, 5000);
    CloseHandle(p->hThread);
    CloseHandle(p->hStop);
    CloseHandle(p->hDrvEvent);
    p->hThread = p->hStop = p->hDrvEvent = NULL;
    EnterCriticalSection(&p->cs);
    if (p->hReacEvent) CloseHandle(p->hReacEvent);
    p->hReacEvent = NULL;
    LeaveCriticalSection(&p->cs);
    p->active = 0;
}

static BOOL pump_start(SHIM *s, PUMP *p, ULONGLONG h64, HANDLE reacEvent)
{
    HANDLE dup = NULL;
    if (!DuplicateHandle(GetCurrentProcess(), reacEvent, GetCurrentProcess(), &dup,
                         0, FALSE, DUPLICATE_SAME_ACCESS))
        return FALSE;

    if (!p->ring) {
        p->ring = (FRAME *)malloc(sizeof(FRAME) * RING_FRAMES);
        if (!p->ring) { CloseHandle(dup); return FALSE; }
    }

    if (p->active) {                  /* REAC re-registered: just swap the event */
        EnterCriticalSection(&p->cs);
        if (p->hReacEvent) CloseHandle(p->hReacEvent);
        p->hReacEvent = dup;
        LeaveCriticalSection(&p->cs);
        return TRUE;
    }

    p->hReacEvent = dup;
    p->hDrvEvent  = CreateEventA(NULL, FALSE, FALSE, NULL);
    p->hStop      = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!p->hDrvEvent || !p->hStop || !set_driver_event(s, h64, p->hDrvEvent)) {
        DWORD e = GetLastError();
        if (p->hDrvEvent) CloseHandle(p->hDrvEvent);
        if (p->hStop) CloseHandle(p->hStop);
        CloseHandle(dup);
        p->hDrvEvent = p->hStop = p->hReacEvent = NULL;
        SetLastError(e);
        return FALSE;
    }
    p->active = 1;
    p->hThread = CreateThread(NULL, 64 * 1024, pump_thread, p, 0, NULL);
    if (!p->hThread) {
        set_driver_event(s, h64, NULL);
        p->active = 1;
        pump_stop(p);
        return FALSE;
    }
    return TRUE;
}

/* ------------------------------------------------------------------ */
/* Exported members                                                    */
/* ------------------------------------------------------------------ */
MEMBER void Shim_Dtor(SHIM *s);
MEMBER void *Shim_ScalarDeletingDtor(SHIM *s, unsigned flags);

static const void *const g_vtbl[] = { (const void *)Shim_ScalarDeletingDtor };

/* ??0CNdisApi@@QAE@PBD@Z / ??0CNdisApi@@QEAA@PEBD@Z */
MEMBER SHIM *Shim_Ctor(SHIM *s, const char *name)
{
    memset(s, 0, sizeof *s);
    s->vtbl = g_vtbl;
    s->hDevice = INVALID_HANDLE_VALUE;
    InitializeSRWLock(&s->lock);

#ifndef _WIN64
    BOOL wow64 = FALSE;
    IsWow64Process(GetCurrentProcess(), &wow64);
    if (!wow64) {
        dbg("32-bit Windows is not supported by this shim (driver structures differ)\n");
        return s;
    }
#endif

    const char *dev = "NDISRD";
    if (name && *name && _stricmp(name, "RDEANDIS") != 0) dev = name;
    char path[64];
    snprintf(path, sizeof path, "\\\\.\\%s", dev);

    /* Same flags as Roland's DLL: no access rights, overlapped. */
    s->hDevice = CreateFileA(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    s->bLoaded = (s->hDevice != INVALID_HANDLE_VALUE);
    dbg("CNdisApi(\"%s\") obj %p -> %s %s (err %lu)\n", name ? name : "(null)", (void *)s,
        path, s->bLoaded ? "opened" : "FAILED", s->bLoaded ? 0UL : GetLastError());

    if (s->bLoaded) {
        K_TCP_AdapterList *k = (K_TCP_AdapterList *)malloc(sizeof *k);
        if (k) { refresh_adapters(s, k); free(k); }
    }
    return s;
}

/* ??1CNdisApi@@UAE@XZ / ??1CNdisApi@@UEAA@XZ */
MEMBER void Shim_Dtor(SHIM *s)
{
    dbg("~CNdisApi obj %p\n", (void *)s);
    if (s->ctx) {
        for (int i = 0; i < ADAPTER_LIST_SIZE; i++) {
            PUMP *p = &s->ctx->pump[i];
            if (p->active) {
                ULONGLONG h64 = s->handle64[i];
                if (h64) set_driver_event(s, h64, NULL);
                pump_stop(p);
            }
            free(p->ring);
            DeleteCriticalSection(&p->cs);
        }
        free(s->ctx);
        s->ctx = NULL;
    }
    if (s->hDevice != INVALID_HANDLE_VALUE) CloseHandle(s->hDevice);
    s->hDevice = INVALID_HANDLE_VALUE;
    s->bLoaded = FALSE;
}

MEMBER void *Shim_ScalarDeletingDtor(SHIM *s, unsigned flags)
{
    Shim_Dtor(s);
    if (flags & 1) dbg("delete of CNdisApi requested; storage belongs to the caller, not freed\n");
    return s;
}

/* ?IsDriverLoaded@CNdisApi@@QAEHXZ */
MEMBER BOOL Shim_IsDriverLoaded(SHIM *s)
{
    TRACE("IsDriverLoaded -> %d\n", s->bLoaded);
    return s->bLoaded;
}

/* ?GetTcpipBoundAdaptersInfo@CNdisApi@@QAEHPAU_TCP_AdapterList@@@Z */
MEMBER BOOL Shim_GetTcpipBoundAdaptersInfo(SHIM *s, R_TCP_AdapterList *out)
{
    if (!out) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    K_TCP_AdapterList *k = (K_TCP_AdapterList *)malloc(sizeof *k);
    if (!k) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }

    BOOL ok = refresh_adapters(s, k);
    if (ok) {
        out->m_nAdapterCount = k->m_nAdapterCount;
        memcpy(out->m_szAdapterNameList, k->m_szAdapterNameList, sizeof out->m_szAdapterNameList);
        for (DWORD i = 0; i < ADAPTER_LIST_SIZE; i++)
            out->m_nAdapterHandle[i] = (i < k->m_nAdapterCount) ? (HANDLE)(ULONG_PTR)(i + 1) : NULL;
        memcpy(out->m_nAdapterMediumList, k->m_nAdapterMediumList, sizeof out->m_nAdapterMediumList);
        memcpy(out->m_czCurrentAddress, k->m_czCurrentAddress, sizeof out->m_czCurrentAddress);
        memcpy(out->m_usMTU, k->m_usMTU, sizeof out->m_usMTU);
    }
    TRACE("GetTcpipBoundAdaptersInfo -> %d (%lu adapters)\n", ok, ok ? k->m_nAdapterCount : 0UL);
    free(k);
    return ok;
}

/* ?SetAdapterMode@CNdisApi@@QAEHPAU_ADAPTER_MODE@@@Z */
MEMBER BOOL Shim_SetAdapterMode(SHIM *s, R_ADAPTER_MODE *m)
{
    if (!m) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    K_ADAPTER_MODE k;
    if (!to64(s, m->hAdapterHandle, &k.hAdapterHandle)) return FALSE;
    k.dwFlags = m->dwFlags;
    BOOL ok = ioctl(s, IOCTL_NDISRD_SET_ADAPTER_MODE, &k, sizeof k, NULL, 0);
    dbg("SetAdapterMode(adapter %u, 0x%lx) -> %d\n",
        (unsigned)(ULONG_PTR)m->hAdapterHandle, m->dwFlags, ok);
    return ok;
}

/* ?SetHwPacketFilter@CNdisApi@@QAEHPAXK@Z */
MEMBER BOOL Shim_SetHwPacketFilter(SHIM *s, HANDLE h, DWORD filter)
{
    BOOL ok = oid_dword(s, h, TRUE, OID_GEN_CURRENT_PACKET_FILTER, &filter);
    dbg("SetHwPacketFilter(adapter %u, 0x%lx) -> %d\n", (unsigned)(ULONG_PTR)h, filter, ok);
    return ok;
}

/* ?GetHwPacketFilter@CNdisApi@@QAEHPAXPAK@Z */
MEMBER BOOL Shim_GetHwPacketFilter(SHIM *s, HANDLE h, DWORD *filter)
{
    if (!filter) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    BOOL ok = oid_dword(s, h, FALSE, OID_GEN_CURRENT_PACKET_FILTER, filter);
    TRACE("GetHwPacketFilter(adapter %u) -> %d (0x%lx)\n", (unsigned)(ULONG_PTR)h, ok, *filter);
    return ok;
}

/* ?SetPacketEvent@CNdisApi@@QAEHPAX0@Z */
MEMBER BOOL Shim_SetPacketEvent(SHIM *s, HANDLE h, HANDLE hEvent)
{
    ULONGLONG h64;
    if (!to64(s, h, &h64)) return FALSE;
    int slot = slot_of(h);
    BOOL ok;

    if (g_emulate && slot >= 0) {
        CTX *c = ctx_get(s);
        if (!c) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        PUMP *p = &c->pump[slot];
        if (hEvent) {
            ok = pump_start(s, p, h64, hEvent);
        } else {
            ok = set_driver_event(s, h64, NULL);
            pump_stop(p);
        }
    } else {
        ok = set_driver_event(s, h64, hEvent);
    }
    dbg("SetPacketEvent(adapter %u, event %p) -> %d%s\n", (unsigned)(ULONG_PTR)h, hEvent, ok,
        g_emulate ? " [signal-rate emulation]" : "");
    return ok;
}

/* ?SetPacketSignalRate@CNdisApi@@QAEHPAXK@Z  (Roland-only) */
MEMBER BOOL Shim_SetPacketSignalRate(SHIM *s, HANDLE h, DWORD rate)
{
    int slot = slot_of(h);
    if (g_emulate && slot >= 0) {
        CTX *c = ctx_get(s);
        if (c) {
            PUMP *p = &c->pump[slot];
            EnterCriticalSection(&p->cs);
            p->rate = rate;
            p->pending = 0;
            LeaveCriticalSection(&p->cs);
        }
        dbg("SetPacketSignalRate(adapter %u, %lu) emulated\n", (unsigned)(ULONG_PTR)h, rate);
    } else {
        dbg("SetPacketSignalRate(adapter %u, %lu) ignored\n", (unsigned)(ULONG_PTR)h, rate);
    }
    return TRUE;
}

/* ?FlushAdapterPacketQueue@CNdisApi@@QAEHPAX@Z */
MEMBER BOOL Shim_FlushAdapterPacketQueue(SHIM *s, HANDLE h)
{
    ULONGLONG h64;
    if (!to64(s, h, &h64)) return FALSE;
    int slot = slot_of(h);
    if (s->ctx && slot >= 0) {
        PUMP *p = &s->ctx->pump[slot];
        EnterCriticalSection(&p->cs);
        p->head = p->count = p->pending = 0;
        LeaveCriticalSection(&p->cs);
    }
    BOOL ok = ioctl(s, IOCTL_NDISRD_FLUSH_ADAPTER_QUEUE, &h64, sizeof h64, NULL, 0);
    TRACE("FlushAdapterPacketQueue(adapter %u) -> %d\n", (unsigned)(ULONG_PTR)h, ok);
    return ok;
}

/* ?ReadPacket@CNdisApi@@QAEHPAU_ETH_REQUEST@@@Z */
MEMBER BOOL Shim_ReadPacket(SHIM *s, R_ETH_REQUEST *req)
{
    stats_tick();
    if (!req || !req->EthPacket) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    R_INTERMEDIATE_BUFFER *dst = req->EthPacket;
    int slot = slot_of(req->hAdapterHandle);

    /* Frames buffered by the pump come first. */
    if (s->ctx && slot >= 0) {
        PUMP *p = &s->ctx->pump[slot];
        BOOL got = FALSE;
        EnterCriticalSection(&p->cs);
        if (p->count) {
            FRAME *f = &p->ring[p->head];
            dst->m_dwDeviceFlags = f->dev;
            dst->m_Length        = f->len;
            dst->m_Flags         = f->flags;
            memcpy(dst->m_IBuffer, f->data, f->len);
            p->head = (p->head + 1) % RING_FRAMES;
            p->count--;
            got = TRUE;
        }
        BOOL pumping = p->active;
        LeaveCriticalSection(&p->cs);
        if (got) {
            InterlockedIncrement(&c_rx_ok);
            count_reac(dst->m_IBuffer, dst->m_Length);
            return TRUE;
        }
        if (pumping) {                 /* driver queue belongs to the pump */
            InterlockedIncrement(&c_rx_empty);
            SetLastError(ERROR_NO_MORE_ITEMS);
            return FALSE;
        }
    }

    ULONGLONG h64;
    if (!to64(s, req->hAdapterHandle, &h64)) { InterlockedIncrement(&c_rx_err); return FALSE; }

    K_INTERMEDIATE_BUFFER kbuf, *kb = &kbuf;
    if (!drv_read(s, h64, kb)) {
        InterlockedIncrement(&c_rx_empty);
        return FALSE;
    }
    if (kb->m_Length > REAC_MAX_FRAME) {
        InterlockedIncrement(&c_rx_err);
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }
    dst->m_dwDeviceFlags = kb->m_dwDeviceFlags;
    dst->m_Length        = kb->m_Length;
    dst->m_Flags         = kb->m_Flags;
    memcpy(dst->m_IBuffer, kb->m_IBuffer, kb->m_Length);
    InterlockedIncrement(&c_rx_ok);
    count_reac(dst->m_IBuffer, dst->m_Length);
    return TRUE;
}

static BOOL send_common(SHIM *s, DWORD code, R_ETH_REQUEST *req)
{
    if (!req || !req->EthPacket) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    R_INTERMEDIATE_BUFFER *src = req->EthPacket;
    if (src->m_Length > REAC_MAX_FRAME) {
        InterlockedIncrement(&c_tx_err);
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }

    K_INTERMEDIATE_BUFFER kbuf, *kb = &kbuf;
    memset(kb, 0, offsetof(K_INTERMEDIATE_BUFFER, m_IBuffer));
    kb->m_dwDeviceFlags = src->m_dwDeviceFlags;
    kb->m_Length        = src->m_Length;
    kb->m_Flags         = src->m_Flags;
    memcpy(kb->m_IBuffer, src->m_IBuffer, src->m_Length);

    K_ETH_REQUEST r;
    if (!to64(s, req->hAdapterHandle, &r.hAdapterHandle)) return FALSE;
    r.EthPacket = (ULONGLONG)(ULONG_PTR)kb;

    BOOL ok = ioctl(s, code, &r, sizeof r, NULL, 0);
    InterlockedIncrement(ok ? &c_tx_ok : &c_tx_err);
    return ok;
}

/* ?SendPacketToAdapter@CNdisApi@@QAEHPAU_ETH_REQUEST@@@Z */
MEMBER BOOL Shim_SendPacketToAdapter(SHIM *s, R_ETH_REQUEST *req)
{
    return send_common(s, IOCTL_NDISRD_SEND_PACKET_TO_ADAPTER, req);
}

/* ?SendPacketToMstcp@CNdisApi@@QAEHPAU_ETH_REQUEST@@@Z */
MEMBER BOOL Shim_SendPacketToMstcp(SHIM *s, R_ETH_REQUEST *req)
{
    return send_common(s, IOCTL_NDISRD_SEND_PACKET_TO_MSTCP, req);
}

/* ------------------------------------------------------------------ */
/* DLL entry                                                           */
/* ------------------------------------------------------------------ */
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)hinst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        char v[8];
        if (GetEnvironmentVariableA("REAC_NDISAPI_TRACE", v, sizeof v) && v[0] == '1') g_trace = TRUE;
        if (GetEnvironmentVariableA("REAC_NDISAPI_SIGNALRATE", v, sizeof v) && v[0] == '0') g_emulate = FALSE;
        g_tlsEvent = TlsAlloc();

        char exe[MAX_PATH];
        GetModuleFileNameA(NULL, exe, sizeof exe);
        const char *base = strrchr(exe, '\\');
        dbg("v" SHIM_VERSION " " SHIM_ARCH " loaded into %s (pid %lu), signal-rate emulation %s, trace %s\n",
            base ? base + 1 : exe, GetCurrentProcessId(),
            g_emulate ? "ON" : "OFF", g_trace ? "ON" : "OFF");
    } else if (reason == DLL_THREAD_DETACH) {
        if (g_tlsEvent != TLS_OUT_OF_INDEXES) {
            HANDLE h = (HANDLE)TlsGetValue(g_tlsEvent);
            if (h) CloseHandle(h);
        }
    } else if (reason == DLL_PROCESS_DETACH) {
        dbg("unloaded\n");
    }
    return TRUE;
}
