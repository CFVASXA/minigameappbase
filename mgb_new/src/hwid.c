// hwid.c —— HWID 真随机：hook RegQueryValueExW 返回随机 MachineGuid/CPU
#include "common.h"

typedef LONG (WINAPI* RegQueryValueExW_fn)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
static RegQueryValueExW_fn g_realRegQuery = NULL;
static uint8_t g_regqOrig[32], g_regqTramp[64];

static wchar_t g_fakeGuid[48];   // 随机 MachineGuid
static wchar_t g_fakeCpu[64];    // 随机 CPU 名（ProcessorNameString）
static volatile LONG g_hwid_ready = 0;

static uint32_t g_rnd_state = 0;
static uint32_t rnd_next(void) {
    uint32_t x = g_rnd_state;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    g_rnd_state = x;
    return x;
}

static void hwid_init_random(void) {
    if (g_hwid_ready) return;
    g_hwid_ready = 1;
    LARGE_INTEGER qpc; QueryPerformanceCounter(&qpc);
    uint64_t seed = (uint64_t)qpc.QuadPart ^ ((uint64_t)GetTickCount64() << 21)
                    ^ (uint64_t)(uintptr_t)&g_fakeGuid ^ ((uint64_t)GetCurrentProcessId() << 33);
    g_rnd_state = (uint32_t)(seed ^ (seed >> 32));
    if (g_rnd_state == 0) g_rnd_state = 0x9E3779B9;

    uint32_t a = rnd_next(), b = rnd_next(), c = rnd_next(), d = rnd_next();
    swprintf_s(g_fakeGuid, 48, L"{%08X-%04X-%04X-%04X-%08X}",
        a, b & 0xFFFF, (c & 0x0FFF) | 0x4000, (d & 0x3FFF) | 0x8000, rnd_next());
    // ProcessorNameString 真实格式
    static const wchar_t* cpuname[] = {
        L"Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz",
        L"Intel(R) Core(TM) i5-9400F CPU @ 2.90GHz",
        L"Intel(R) Core(TM) i9-10900K CPU @ 3.70GHz",
        L"AMD Ryzen 7 3700X 8-Core Processor",
        L"AMD Ryzen 5 3600 6-Core Processor",
    };
    swprintf_s(g_fakeCpu, 64, L"%s", cpuname[b % 5]);
    mlogf("HWID: 随机值已生成 MachineGuid=%ls CPU=%ls", g_fakeGuid, g_fakeCpu);
}

static LONG WINAPI RegQueryDetour(HKEY k, LPCWSTR name, LPDWORD rsvd, LPDWORD typ, LPBYTE data, LPDWORD cb) {
    LONG r = g_realRegQuery(k, name, rsvd, typ, data, cb);
    if (r == ERROR_SUCCESS && name && data && cb && *cb > 0) {
        const wchar_t* rnd = NULL;
        if (!_wcsicmp(name, L"MachineGuid")) rnd = g_fakeGuid;
        else if (!_wcsicmp(name, L"ProcessorNameString")) rnd = g_fakeCpu;
        else if (!_wcsicmp(name, L"Identifier")) rnd = g_fakeCpu;
        if (rnd) {
            size_t n = (wcslen(rnd) + 1) * 2;
            if (n > *cb) n = *cb;
            memcpy(data, rnd, n);
        }
    }
    return r;
}

void install_hwid_random(void) {
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    RegQueryValueExW_fn rq = kb ? (RegQueryValueExW_fn)GetProcAddress(kb, "RegQueryValueExW") : NULL;
    if (!rq) {
        HMODULE a = GetModuleHandleA("advapi32.dll");
        if (!a) a = LoadLibraryA("advapi32.dll");
        if (a) rq = (RegQueryValueExW_fn)GetProcAddress(a, "RegQueryValueExW");
    }
    if (!rq) { mlog("HWID: RegQueryValueExW 未找到"); return; }
    size_t ol = 0, tl = 0;
    if (inline_hook((void*)rq, (void*)RegQueryDetour, g_regqOrig, &ol, g_regqTramp, &tl)) {
        g_realRegQuery = (RegQueryValueExW_fn)(intptr_t)g_regqTramp;
        hwid_init_random();  // hook 安装时（单线程）就生成好随机值，避免运行时竞态
        mlogf("HWID: RegQueryValueExW hook @%p", (void*)rq);
    } else mlog("HWID: RegQueryValueExW LDE 失败");
}
