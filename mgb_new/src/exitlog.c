// exitlog.c —— 退出日志 hook（定位退出路径）
#include "common.h"

typedef void (WINAPI* ExitProcessFn)(UINT);
typedef BOOL (WINAPI* TerminateProcessFn)(HANDLE, UINT);
typedef LONG (NTAPI* NtTerminateProcessFn)(HANDLE, LONG);
typedef void (NTAPI* RtlFailFastFn)(DWORD);
typedef void (CDECL* AbortFn)(void);
typedef void (NTAPI* RtlExitUserProcessFn)(LONG);

static ExitProcessFn g_realExit = NULL;
static TerminateProcessFn g_realTerm = NULL;
static NtTerminateProcessFn g_realNtTerm = NULL;
static RtlFailFastFn g_realFailFast = NULL;
static AbortFn g_realAbort = NULL;
static RtlExitUserProcessFn g_realRtlExit = NULL;

static void log_caller(const char* tag, void* ret, UINT code) {
    HMODULE mod = NULL;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCSTR)ret, &mod);
    char mn[MAX_PATH] = "?";
    if (mod) GetModuleFileNameA(mod, mn, MAX_PATH);
    mlogf("!!! %s code=%u(0x%X) caller=%p module=%s", tag, code, code, ret, mn);
}

static void WINAPI ExitDetour(UINT code) {
    log_caller("ExitProcess", _ReturnAddress(), code);
    g_realExit(code);
}
static BOOL WINAPI TermDetour(HANDLE hp, UINT code) {
    log_caller("TerminateProcess", _ReturnAddress(), code);
    return g_realTerm(hp, code);
}
static LONG NTAPI NtTermDetour(HANDLE hp, LONG code) {
    log_caller("NtTerminateProcess", _ReturnAddress(), (UINT)code);
    return g_realNtTerm(hp, code);
}
static void NTAPI FailFastDetour(DWORD code) {
    log_caller("RtlFailFast", _ReturnAddress(), code);
    g_realFailFast(code);
}
static void CDECL AbortDetour(void) {
    log_caller("abort", _ReturnAddress(), 0);
    g_realAbort();
}
static void NTAPI RtlExitDetour(LONG code) {
    log_caller("RtlExitUserProcess", _ReturnAddress(), (UINT)code);
    g_realRtlExit(code);
}

void install_exitlog(void) {
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (!nt) nt = LoadLibraryA("ntdll.dll");

    ExitProcessFn ex = kb ? (ExitProcessFn)GetProcAddress(kb, "ExitProcess") : NULL;
    if (ex) {
        void* tramp = NULL;
        if (inline_hook((void*)ex, (void*)ExitDetour, &tramp)) {
            g_realExit = (ExitProcessFn)tramp;
            mlogf("ExitLog: ExitProcess hook @%p", (void*)ex);
        } else mlog("ExitLog: ExitProcess LDE 失败");
    }
    TerminateProcessFn tm = kb ? (TerminateProcessFn)GetProcAddress(kb, "TerminateProcess") : NULL;
    if (tm) {
        void* tramp = NULL;
        if (inline_hook((void*)tm, (void*)TermDetour, &tramp)) {
            g_realTerm = (TerminateProcessFn)tramp;
            mlogf("ExitLog: TerminateProcess hook @%p", (void*)tm);
        } else mlog("ExitLog: TerminateProcess LDE 失败");
    }
    NtTerminateProcessFn ntm = nt ? (NtTerminateProcessFn)GetProcAddress(nt, "NtTerminateProcess") : NULL;
    if (ntm) {
        void* tramp = NULL;
        if (inline_hook((void*)ntm, (void*)NtTermDetour, &tramp)) {
            g_realNtTerm = (NtTerminateProcessFn)tramp;
            mlogf("ExitLog: NtTerminateProcess hook @%p", (void*)ntm);
        } else mlog("ExitLog: NtTerminateProcess LDE 失败");
    }
    RtlFailFastFn ff = nt ? (RtlFailFastFn)GetProcAddress(nt, "RtlFailFast") : NULL;
    if (ff) {
        void* tramp = NULL;
        if (inline_hook((void*)ff, (void*)FailFastDetour, &tramp)) {
            g_realFailFast = (RtlFailFastFn)tramp;
            mlogf("ExitLog: RtlFailFast hook @%p", (void*)ff);
        } else mlog("ExitLog: RtlFailFast LDE 失败");
    }
    RtlExitUserProcessFn re = nt ? (RtlExitUserProcessFn)GetProcAddress(nt, "RtlExitUserProcess") : NULL;
    if (re) {
        void* tramp = NULL;
        if (inline_hook((void*)re, (void*)RtlExitDetour, &tramp)) {
            g_realRtlExit = (RtlExitUserProcessFn)tramp;
            mlogf("ExitLog: RtlExitUserProcess hook @%p", (void*)re);
        } else mlog("ExitLog: RtlExitUserProcess LDE 失败");
    }
    HMODULE ucrt = GetModuleHandleA("ucrtbase.dll");
    if (!ucrt) ucrt = LoadLibraryA("ucrtbase.dll");
    AbortFn ab = ucrt ? (AbortFn)GetProcAddress(ucrt, "abort") : NULL;
    if (ab) {
        void* tramp = NULL;
        if (inline_hook((void*)ab, (void*)AbortDetour, &tramp)) {
            g_realAbort = (AbortFn)tramp;
            mlogf("ExitLog: abort hook @%p", (void*)ab);
        } else mlog("ExitLog: abort LDE 失败");
    }
}
