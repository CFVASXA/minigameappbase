// crash.c —— VEH 崩溃处理器（记录崩溃调用栈）
#include "common.h"

LONG CALLBACK crash_veh(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    void* ip = ep->ExceptionRecord->ExceptionAddress;
    // 过滤良性异常
    if (code == 0x4001000A || code == 0x40010006 || code == 0x406D1388 || code == 0xE24C4A02)
        return EXCEPTION_CONTINUE_SEARCH;

    int is_fatal = (code == 0xC0000005 || code == 0xC0000409 || code == 0xC0000602 ||
                    code == 0xC0000374 || code == 0x80000003 || code == 0x80000004 ||
                    code == 0xC000001D || code == 0xC0000094 || code == 0xC00000FD ||
                    code == 0xC0000006);
    static volatile LONG g_cpp_count = 0;
    int is_cpp = (code == 0xE06D7363);
    int log_stack = is_fatal || (is_cpp && InterlockedIncrement(&g_cpp_count) <= 5);

    mlogf("VEH: 异常 0x%08X @ %p%s", code, ip, is_fatal ? " [FATAL]" : (is_cpp ? " [C++throw]" : ""));

    if (log_stack) {
        void* bt[16];
        USHORT n = RtlCaptureStackBackTrace(0, 16, bt, NULL);
        for (USHORT i = 0; i < n; ++i) {
            HMODULE m = NULL;
            GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)bt[i], &m);
            char mn[MAX_PATH] = "?";
            if (m) {
                GetModuleFileNameA(m, mn, MAX_PATH);
                const char* base = strrchr(mn, '\\');
                if (base) mn[0] = 0, strcpy_s(mn, MAX_PATH, base + 1);
            }
            uintptr_t rva = (uintptr_t)bt[i] - (m ? (uintptr_t)m : (uintptr_t)bt[i]);
            mlogf("    #%u %p (%s+0x%zx)", i, bt[i], mn, (size_t)rva);
        }
        // 手动栈回溯（RIP 可能在数据区时 RtlCaptureStackBackTrace 会失败）
        CONTEXT* c = ep->ContextRecord;
        if (c) {
            uintptr_t rsp = (uintptr_t)c->Rsp;
            mlogf("    手动栈回溯 RIP=%p RSP=%p", (void*)c->Rip, (void*)c->Rsp);
            for (int i = 0; i < 24; ++i) {
                uintptr_t slot = rsp + (uintptr_t)i * 8;
                uintptr_t addr = 0;
                __try { addr = *(uintptr_t*)slot; } __except (EXCEPTION_EXECUTE_HANDLER) { break; }
                if (addr < 0x10000) continue;
                HMODULE m = NULL;
                if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                       (LPCSTR)addr, &m) && m) {
                    char mn[MAX_PATH] = "?";
                    GetModuleFileNameA(m, mn, MAX_PATH);
                    const char* base = strrchr(mn, '\\');
                    if (base) mn[0] = 0, strcpy_s(mn, MAX_PATH, base + 1);
                    uintptr_t rva = addr - (uintptr_t)m;
                    mlogf("    [rsp+%d] %p (%s+0x%zx)", i * 8, (void*)addr, mn, (size_t)rva);
                }
            }
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
