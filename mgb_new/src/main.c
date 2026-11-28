// main.c —— 主入口：Ordinal1 + DllMain
#include "common.h"

typedef void (*engine_fn)(uint64_t, uint64_t, const char*, uint64_t);

void Ordinal1(void) {
    mlog("=== Ordinal1 进入 ===");
    char modebuf[32];
    DWORD m = GetEnvironmentVariableA("MGB_MODE", modebuf, sizeof(modebuf));
    g_mode = (m > 0) ? (int)strtol(modebuf, NULL, 10) : 0;
    mlogf("MGB_MODE = %d", g_mode);

    // 加载 libiworld
    wchar_t dir[MAX_PATH]; wchar_t real[MAX_PATH * 2];
    GetModuleFileNameW(NULL, dir, MAX_PATH);
    wchar_t* slash = wcsrchr(dir, L'\\');
    if (slash) *(slash + 1) = 0;
    swprintf_s(real, MAX_PATH * 2, L"%slibiworld.dll", dir);
    HMODULE h = LoadLibraryW(real);
    if (!h) h = LoadLibraryExW(real, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!h) { mlogf("libiworld 加载失败 err=%lu", (unsigned long)GetLastError()); ExitProcess(0); }
    mlogf("libiworld 已加载 @%p", (void*)h);

    MODULEINFO mi;
    if (!GetModuleInformation(GetCurrentProcess(), h, &mi, sizeof(mi))) { mlog("GetModuleInformation 失败"); return; }
    uint8_t* base = (uint8_t*)mi.lpBaseOfDll;
    size_t size = mi.SizeOfImage;

    // 安装各模块
    apply_bypass(base, size);
    install_exitlog();
    install_hwid_random();
    install_popup_block();

    // 引擎入口（函数序言直接命中 0x819d60）
    size_t hits[8];
    size_t n = aob_scan(base, size,
        "48 89 5C 24 ?? 48 89 6C 24 ?? 48 89 74 24 ?? 48 89 7C 24 ?? 41 56 "
        "48 83 EC 30 4C 8B F1 41 8B F9 B9 D0 00 00 00 49 8B F0 48 8B EA E8", hits, 8);
    if (n == 0) { mlog("引擎入口 AOB 未命中"); return; }
    engine_fn engine = (engine_fn)(base + hits[0]);
    mlogf("引擎入口 = %p (RVA %zx)", (void*)engine, (size_t)hits[0]);

    mlog("调用引擎入口");
    engine(0, 0, "apiid=110", 1);
    mlog("引擎入口返回");
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID lpReserved) {
    (void)lpReserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(inst);
        AddVectoredExceptionHandler(1, crash_veh);
        char path[MAX_PATH];
        GetModuleFileNameA(NULL, path, MAX_PATH);
        mlogf("DllMain ATTACH: host=%s", path);
    }
    return TRUE;
}
