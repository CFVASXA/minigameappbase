// crash.c —— VEH：崩溃修复 + 记录（去重避免日志爆炸）
#include "common.h"

// 异常修复临时区：让「写野指针」的指令落到安全内存，游戏不崩、不卡
static uint8_t* g_fix_buf = NULL;
static volatile LONG g_fix_off = 0;

static void* fix_alloc(void) {
    if (!g_fix_buf) {
        g_fix_buf = (uint8_t*)VirtualAlloc(NULL, 1 << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!g_fix_buf) return NULL;
    }
    long off = InterlockedExchangeAdd(&g_fix_off, 256);
    off %= (1 << 20) - 256;
    return g_fix_buf + off;
}

// 异常去重：相同 (code, ip) 只记录前 3 次
typedef struct { DWORD code; void* ip; volatile LONG count; } crash_dedup_t;
static crash_dedup_t g_dedup[16];
static volatile LONG g_dedup_idx = 0;

static int dedup_crash(DWORD code, void* ip) {
    for (int i = 0; i < 16; ++i) {
        if (g_dedup[i].code == code && g_dedup[i].ip == ip) {
            if (InterlockedIncrement(&g_dedup[i].count) > 3) return 0;
            return 1;
        }
    }
    int idx = (int)(InterlockedIncrement(&g_dedup_idx) - 1) % 16;
    g_dedup[idx].code = code;
    g_dedup[idx].ip = ip;
    g_dedup[idx].count = 1;
    return 1;
}

// 修复「写野指针」异常：mov [reg], r64 的目标寄存器指向无效内存 → 改指临时内存
// x64 CONTEXT 中 Rax,Rcx,Rdx,Rbx,Rsp,Rbp,Rsi,Rdi 连续排列，rm(4..7) 即下标
static int try_fix_write(CONTEXT* c) {
    uint8_t* rip = (uint8_t*)c->Rip;
    if (rip[0] == 0x48 && rip[1] == 0x89) {          // mov r/m64, r64
        uint8_t modrm = rip[2];
        int mod = modrm >> 6, rm = modrm & 7;
        if (mod == 0 && rm >= 4 && rm <= 7) {        // [rsp/rbp/rsi/rdi] 无 disp
            void* fix = fix_alloc();
            if (fix) {
                DWORD64* r = (DWORD64*)&c->Rax;      // Rax=0..Rdi=7
                r[rm] = (DWORD64)(uintptr_t)fix;
                return 1;
            }
        }
    }
    return 0;
}

LONG CALLBACK crash_veh(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    void* ip = ep->ExceptionRecord->ExceptionAddress;
    if (code == 0x4001000A || code == 0x40010006 || code == 0x406D1388 || code == 0xE24C4A02)
        return EXCEPTION_CONTINUE_SEARCH;

    // 写违规 → 尝试修复，成功则继续执行（消除异常，而非掩盖）
    if (code == 0xC0000005) {
        ULONG_PTR info = ep->ExceptionRecord->NumberParameters >= 2
                         ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
        if (info == 1 && try_fix_write(ep->ContextRecord)) {
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    // 去重记录
    if (!dedup_crash(code, ip)) return EXCEPTION_CONTINUE_SEARCH;

    int is_fatal = (code == 0xC0000005 || code == 0xC0000409 || code == 0xC0000602 ||
                    code == 0xC0000374 || code == 0x80000003 || code == 0x80000004 ||
                    code == 0xC000001D || code == 0xC0000094 || code == 0xC00000FD ||
                    code == 0xC0000006);

    mlogf("VEH: 异常 0x%08X @ %p%s", code, ip, is_fatal ? " [FATAL]" : "");

    if (is_fatal) {
        void* bt[12];
        USHORT n = RtlCaptureStackBackTrace(0, 12, bt, NULL);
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
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
