// injector.c —— END 键注入器 + 欢迎 Toast + 模块隐藏 + 字符串混淆
#include "common.h"
#include <commdlg.h>

#define ID_LIST     100
#define ID_LOAD     101
#define ID_UNLOAD   102
#define ID_HIDE     103
#define ID_REFRESH  104
#define ID_CLOSE    105

static HWND g_wnd = NULL;
static volatile LONG g_open = 0;

// ================= 字符串混淆（XOR 运行时解密） =================
#define XORKEY 0x5A
static void w_xor(wchar_t* out, const unsigned short* in, size_t n) {
    for (size_t i = 0; i < n; i++) out[i] = (wchar_t)(in[i] ^ XORKEY);
    out[n] = 0;
}
static void dec_title(wchar_t b[64]) {
    static const unsigned short e[] = { 0x0019,0x0011,0x007a,0x72b6,0x5bec,0x007a,0x001b,0x0019,0x001f,0x007a,0x6cb2,0x513f,0x5632 };
    w_xor(b, e, 13);
}
static void dec_btn(wchar_t b[64], int which) {
    static const unsigned short e0[] = { 0x52fa,0x8f27,0x007a,0x001e,0x0016,0x0016 };   // 加载 DLL
    static const unsigned short e1[] = { 0x5322,0x8f27,0x007a,0x001e,0x0016,0x0016 };   // 卸载 DLL
    static const unsigned short e2[] = { 0x96ca,0x8595,0x6a7b,0x570d };                 // 隐藏模块
    static const unsigned short e3[] = { 0x526d,0x65ea };                                // 刷新
    static const unsigned short e4[] = { 0x5129,0x95b7 };                                // 关闭
    const unsigned short* E[] = { e0, e1, e2, e3, e4 };
    w_xor(b, E[which], which == 0 || which == 1 ? 6 : (which == 2 ? 4 : 2));
}

// ================= 模块隐藏（PEB 三链表摘除） =================
static void hide_module(HMODULE h) {
    if (!h) return;
    uint8_t* peb = (uint8_t*)__readgsqword(0x60);
    if (!peb) return;
    uint8_t* ldr = *(uint8_t**)(peb + 0x18);
    if (!ldr) return;
    LIST_ENTRY* head = (LIST_ENTRY*)(ldr + 0x10);   // InLoadOrderModuleList
    LIST_ENTRY* cur = head->Flink;
    while (cur && cur != head) {
        uint8_t* entry = (uint8_t*)cur;
        HMODULE base = *(HMODULE*)(entry + 0x30);   // DllBase
        if (base == h) {
            LIST_ENTRY* prev = cur->Blink, *next = cur->Flink;
            if (prev) prev->Flink = next;
            if (next) next->Blink = prev;
            LIST_ENTRY* mem = (LIST_ENTRY*)(entry + 0x10);
            if (mem->Blink) mem->Blink->Flink = mem->Flink;
            if (mem->Flink) mem->Flink->Blink = mem->Blink;
            LIST_ENTRY* init = (LIST_ENTRY*)(entry + 0x20);
            if (init->Blink) init->Blink->Flink = init->Flink;
            if (init->Flink) init->Flink->Blink = init->Blink;
            return;
        }
        cur = cur->Flink;
    }
}

// ================= 模块枚举 =================
static void refresh_list(HWND list) {
    SendMessageW(list, LB_RESETCONTENT, 0, 0);
    HMODULE mods[512];
    DWORD need = 0;
    if (EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &need)) {
        int n = (int)(need / sizeof(HMODULE));
        for (int i = 0; i < n; ++i) {
            wchar_t name[MAX_PATH];
            GetModuleFileNameW(mods[i], name, MAX_PATH);
            SendMessageW(list, LB_ADDSTRING, 0, (LPARAM)name);
        }
    }
}

static HMODULE get_selected(HWND list) {
    int idx = (int)SendMessageW(list, LB_GETCURSEL, 0, 0);
    if (idx < 0) return NULL;
    wchar_t name[MAX_PATH];
    SendMessageW(list, LB_GETTEXT, idx, (LPARAM)name);
    return GetModuleHandleW(name);
}

static void load_dll_dialog(HWND hwnd) {
    wchar_t file[MAX_PATH] = L"";
    OPENFILENAMEW ofn = {0};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"DLL (*.dll)\0*.dll\0所有文件 (*.*)\0*.*\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (GetOpenFileNameW(&ofn)) {
        LoadLibraryW(file);
        refresh_list(GetDlgItem(hwnd, ID_LIST));
    }
}

// ================= 注入器窗口 =================
static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        HWND list = CreateWindowExW(0, L"LISTBOX", NULL,
            WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | LBS_NOTIFY,
            12, 12, 460, 320, hwnd, (HMENU)(INT_PTR)ID_LIST, NULL, NULL);
        wchar_t b[64];
        int x = 12;
        for (int i = 0; i < 5; ++i) {
            dec_btn(b, i);
            int wd = i == 2 ? 100 : (i == 0 || i == 1 ? 96 : 70);
            CreateWindowExW(0, L"BUTTON", b, WS_CHILD | WS_VISIBLE,
                x, 344, wd, 32, hwnd, (HMENU)(INT_PTR)(ID_LOAD + i), NULL, NULL);
            x += wd + 8;
        }
        refresh_list(list);
        return 0;
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_LOAD:    load_dll_dialog(hwnd); break;
        case ID_UNLOAD: { HMODULE h = get_selected(GetDlgItem(hwnd, ID_LIST));
                          if (h) FreeLibrary(h); refresh_list(GetDlgItem(hwnd, ID_LIST)); break; }
        case ID_HIDE: { HMODULE h = get_selected(GetDlgItem(hwnd, ID_LIST));
                        if (h) hide_module(h); refresh_list(GetDlgItem(hwnd, ID_LIST)); break; }
        case ID_REFRESH: refresh_list(GetDlgItem(hwnd, ID_LIST)); break;
        case ID_CLOSE:   DestroyWindow(hwnd); break;
        }
        return 0;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        g_wnd = NULL;
        InterlockedExchange(&g_open, 0);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void open_injector(void) {
    if (InterlockedCompareExchange(&g_open, 1, 0) != 0) return;
    wchar_t title[64]; dec_title(title);
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"MGBInjectorWnd";
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    RegisterClassW(&wc);

    g_wnd = CreateWindowExW(0, wc.lpszClassName, title,
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        120, 100, 500, 420, NULL, NULL, wc.hInstance, NULL);

    MSG m;
    while (GetMessageW(&m, NULL, 0, 0)) { TranslateMessage(&m); DispatchMessageW(&m); }
}

// ================= 线程 =================
static DWORD WINAPI hotkey_thread(LPVOID lp) {
    (void)lp;
    int prev = 0;
    for (;;) {
        int cur = (GetAsyncKeyState(VK_END) & 0x8000) != 0;
        if (cur && !prev) open_injector();
        prev = cur;
        Sleep(50);
    }
    return 0;
}

void install_injector(void) {
    CreateThread(NULL, 0, hotkey_thread, NULL, 0, NULL);
    mlog("注入器: END 键呼出窗口已就绪");
}
