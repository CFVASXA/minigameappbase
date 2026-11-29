// crash.c —— VEH：崩溃修复（仅限插件模块）+ 记录
// 安全原则：只修复「plugins 加载的插件 DLL」调用栈引发的崩溃；
//           游戏本体 / 系统 DLL 的崩溃一律不碰，避免破坏关键路径导致系统不稳定。
#include "common.h"

// 修复临时区：16MB 可读写内存，按 4KB 块轮转
static uint8_t* g_fix_buf = NULL;
static volatile LONG g_fix_off = 0;

static void* fix_alloc(void) {
    if (!g_fix_buf) {
        g_fix_buf = (uint8_t*)VirtualAlloc(NULL, 16 << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!g_fix_buf) return NULL;
    }
    long off = InterlockedExchangeAdd(&g_fix_off, 4096);
    off %= (16 << 20) - 4096;
    return g_fix_buf + off;
}

// ================= 插件模块登记（main.c 的 load_plugins 调用） =================
#define MAX_PLUGIN 64
typedef struct { uint8_t* base; size_t size; } plugin_mod_t;
static plugin_mod_t g_plugins[MAX_PLUGIN];
static volatile LONG g_plugin_count = 0;

void add_plugin_module(HMODULE h) {
    MODULEINFO mi;
    if (!GetModuleInformation(GetCurrentProcess(), h, &mi, sizeof(mi))) return;
    int i = InterlockedIncrement(&g_plugin_count) - 1;
    if (i < MAX_PLUGIN) {
        g_plugins[i].base = (uint8_t*)mi.lpBaseOfDll;
        g_plugins[i].size = mi.SizeOfImage;
    }
}

static int in_plugins(void* ip) {
    for (long i = 0; i < g_plugin_count && i < MAX_PLUGIN; ++i)
        if ((uint8_t*)ip >= g_plugins[i].base && (uint8_t*)ip < g_plugins[i].base + g_plugins[i].size) return 1;
    return 0;
}

// 调用栈里是否包含插件模块（崩溃点可能在系统 DLL，但调用者是插件）
static int plugin_in_stack(void) {
    void* bt[10];
    USHORT n = RtlCaptureStackBackTrace(0, 10, bt, NULL);
    for (USHORT i = 0; i < n; ++i)
        if (in_plugins(bt[i])) return 1;
    return 0;
}

// ================= 指令解析 =================
static int parse_mem_base(const uint8_t* p) {
    int i = 0, rex = 0;
    for (int k = 0; k < 4; ++k) {
        uint8_t b = p[i];
        if (b == 0x66 || b == 0x67 || b == 0xF2 || b == 0xF3 ||
            b == 0x64 || b == 0x65 || b == 0x2E || b == 0x3E || b == 0x36 || b == 0x26 || b == 0xF0) {
            i++; continue;
        }
        if ((b & 0xF0) == 0x40) { rex = b; i++; continue; }
        break;
    }
    uint8_t op = p[i];
    if (op == 0x0F) {
        uint8_t op2 = p[i + 1];
        if (op2 == 0x38 || op2 == 0x3A) i += 3; else i += 2;
    } else i += 1;
    uint8_t modrm = p[i];
    int mod = modrm >> 6, rm = modrm & 7;
    if (mod == 3) return -1;
    int base = rm;
    if (rm == 4) {
        uint8_t sib = p[i + 1];
        base = sib & 7;
        if (base == 5 && mod == 0) return -1;
    } else if (rm == 5 && mod == 0) return -1;
    if (rex & 0x01) base += 8;
    return base;
}

static int try_fix_av(CONTEXT* c, ULONG_PTR info) {
    if (info == 8) return 0;                          // 执行违规不修（风险高）
    int base = parse_mem_base((const uint8_t*)c->Rip);
    if (base < 0 || base > 15 || base == 4) return 0;  // rsp 不修
    void* fix = fix_alloc();
    if (!fix) return 0;
    DWORD64* r = (DWORD64*)&c->Rax;
    r[base] = (DWORD64)(uintptr_t)fix;
    return 1;
}

// ================= 去重记录 =================
typedef struct { DWORD code; void* ip; volatile LONG count; } crash_dedup_t;
static crash_dedup_t g_dedup[16];
static volatile LONG g_dedup_idx = 0;
static volatile LONG g_fix_count = 0;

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

LONG CALLBACK crash_veh(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    void* ip = ep->ExceptionRecord->ExceptionAddress;
    if (code == 0x4001000A || code == 0x40010006 || code == 0x406D1388 || code == 0xE24C4A02)
        return EXCEPTION_CONTINUE_SEARCH;

    // 访问违规：只在「插件调用栈」里修复，游戏/系统崩溃绝不碰
    if (code == 0xC0000005 && plugin_in_stack()) {
        ULONG_PTR info = ep->ExceptionRecord->NumberParameters >= 2
                         ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
        if (try_fix_av(ep->ContextRecord, info)) {
            if (InterlockedIncrement(&g_fix_count) <= 8)
                mlogf("修复: 插件崩溃 %s违规 @ %p", info == 1 ? "写" : "读", ip);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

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
