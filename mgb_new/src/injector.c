// injector.c —— END 键呼出注入器窗口：列出已加载模块 + 手动加载 DLL
#include "common.h"
#include <commdlg.h>

#define ID_LIST   100
#define ID_LOAD   101
#define ID_REFRESH 102
#define ID_CLOSE  103

static HWND g_wnd = NULL;
static volatile LONG g_open = 0;   // 窗口是否已打开

// 枚举当前进程已加载的模块，填充 ListBox
static void refresh_list(HWND list) {
    SendMessageW(list, LB_RESETCONTENT, 0, 0);
    HMODULE mods[512];
    DWORD need = 0;
    HANDLE p = GetCurrentProcess();
    if (EnumProcessModules(p, mods, sizeof(mods), &need)) {
        int n = (int)(need / sizeof(HMODULE));
        for (int i = 0; i < n; ++i) {
            wchar_t name[MAX_PATH];
            GetModuleFileNameW(mods[i], name, MAX_PATH);
            SendMessageW(list, LB_ADDSTRING, 0, (LPARAM)name);
        }
    }
}

// 打开文件对话框选择 DLL 并加载
static void load_dll_dialog(HWND hwnd) {
    wchar_t file[MAX_PATH] = L"";
    OPENFILENAMEW ofn = {0};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"DLL 文件 (*.dll)\0*.dll\0所有文件 (*.*)\0*.*\0";
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (GetOpenFileNameW(&ofn)) {
        HMODULE h = LoadLibraryW(file);
        mlogf("注入器: 加载 %ls %s", file, h ? "OK" : "失败");
        if (h) {
            HWND list = GetDlgItem(hwnd, ID_LIST);
            refresh_list(list);
        }
    }
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        HWND list = CreateWindowExW(0, L"LISTBOX", NULL,
            WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | LBS_NOTIFY,
            10, 10, 360, 300, hwnd, (HMENU)(INT_PTR)ID_LIST, NULL, NULL);
        CreateWindowExW(0, L"BUTTON", L"加载 DLL", WS_CHILD | WS_VISIBLE,
            10, 320, 110, 30, hwnd, (HMENU)(INT_PTR)ID_LOAD, NULL, NULL);
        CreateWindowExW(0, L"BUTTON", L"刷新", WS_CHILD | WS_VISIBLE,
            130, 320, 110, 30, hwnd, (HMENU)(INT_PTR)ID_REFRESH, NULL, NULL);
        CreateWindowExW(0, L"BUTTON", L"关闭", WS_CHILD | WS_VISIBLE,
            250, 320, 110, 30, hwnd, (HMENU)(INT_PTR)ID_CLOSE, NULL, NULL);
        refresh_list(list);
        return 0;
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_LOAD:    load_dll_dialog(hwnd); break;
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
    if (InterlockedCompareExchange(&g_open, 1, 0) != 0) return;  // 已打开
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"MGBInjectorWnd";
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));  // IDC_ARROW
    RegisterClassW(&wc);

    g_wnd = CreateWindowExW(0, wc.lpszClassName, L"注入器",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        100, 100, 400, 400, NULL, NULL, wc.hInstance, NULL);

    // 消息循环（阻塞当前线程直到窗口关闭）
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

// 热键监控线程：轮询 END 键，边沿触发
static DWORD WINAPI hotkey_thread(LPVOID lp) {
    (void)lp;
    int prev = 0;
    for (;;) {
        int cur = (GetAsyncKeyState(VK_END) & 0x8000) != 0;
        if (cur && !prev) open_injector();   // 按下沿
        prev = cur;
        Sleep(50);
    }
    return 0;
}

void install_injector(void) {
    CreateThread(NULL, 0, hotkey_thread, NULL, 0, NULL);
    mlog("注入器: END 键呼出窗口已就绪");
}
