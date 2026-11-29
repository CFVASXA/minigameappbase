// injector.c —— END 键注入器（GDI+ 现代深色 UI）
#include "common.h"
#include <commdlg.h>
#include <objidl.h>
#include <gdiplus.h>
#pragma comment(lib, "gdiplus.lib")

#define ID_LIST     100
#define ID_LOAD     101
#define ID_UNLOAD   102
#define ID_HIDE     103
#define ID_REFRESH  104
#define ID_CLOSE    105

static HWND g_wnd = NULL;
static volatile LONG g_open = 0;
static ULONG_PTR g_gdiplusToken = 0;

// 颜色
static const Gdiplus::Color C_BG(255, 18, 18, 30);
static const Gdiplus::Color C_PANEL(255, 26, 26, 42);
static const Gdiplus::Color C_GOLD(255, 255, 205, 60);
static const Gdiplus::Color C_TEXT(255, 225, 225, 235);
static const Gdiplus::Color C_DIM(255, 150, 150, 165);
static const Gdiplus::Color C_BTN(255, 44, 44, 66);
static const Gdiplus::Color C_BTN_HOVER(255, 70, 70, 100);
static const Gdiplus::Color C_LINE(255, 60, 60, 90);

// ================= 字符串混淆 =================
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
    static const unsigned short e0[] = { 0x52fa,0x8f27,0x007a,0x001e,0x0016,0x0016 };
    static const unsigned short e1[] = { 0x5322,0x8f27,0x007a,0x001e,0x0016,0x0016 };
    static const unsigned short e2[] = { 0x96ca,0x8595,0x6a7b,0x570d };
    static const unsigned short e3[] = { 0x526d,0x65ea };
    static const unsigned short e4[] = { 0x5129,0x95b7 };
    const unsigned short* E[] = { e0, e1, e2, e3, e4 };
    w_xor(b, E[which], which == 0 || which == 1 ? 6 : (which == 2 ? 4 : 2));
}

// ================= 模块隐藏 =================
static void hide_module(HMODULE h) {
    if (!h) return;
    uint8_t* peb = (uint8_t*)__readgsqword(0x60);
    if (!peb) return;
    uint8_t* ldr = *(uint8_t**)(peb + 0x18);
    if (!ldr) return;
    LIST_ENTRY* head = (LIST_ENTRY*)(ldr + 0x10);
    LIST_ENTRY* cur = head->Flink;
    while (cur && cur != head) {
        uint8_t* entry = (uint8_t*)cur;
        if (*(HMODULE*)(entry + 0x30) == h) {
            if (cur->Blink) cur->Blink->Flink = cur->Flink;
            if (cur->Flink) cur->Flink->Blink = cur->Blink;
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

// ================= GDI+ 绘制辅助 =================
static void fill_round_rect(Gdiplus::Graphics& g, const Gdiplus::Color& c, int x, int y, int w, int h, int r) {
    Gdiplus::GraphicsPath path;
    path.AddArc(x, y, r * 2, r * 2, 180, 90);
    path.AddArc(x + w - r * 2, y, r * 2, r * 2, 270, 90);
    path.AddArc(x + w - r * 2, y + h - r * 2, r * 2, r * 2, 0, 90);
    path.AddArc(x, y + h - r * 2, r * 2, r * 2, 90, 90);
    path.CloseFigure();
    Gdiplus::SolidBrush br(c);
    g.FillPath(&br, &path);
}

static void draw_text(Gdiplus::Graphics& g, const wchar_t* s, float x, float y, float size,
                      const Gdiplus::Color& c, int bold, Gdiplus::StringAlignment align) {
    Gdiplus::FontFamily ff(L"微软雅黑");
    Gdiplus::Font font(&ff, size, bold ? Gdiplus::FontStyleBold : Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
    Gdiplus::SolidBrush br(c);
    Gdiplus::StringFormat sf;
    sf.SetAlignment(align);
    sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
    g.DrawString(s, -1, &font, Gdiplus::PointF(x, y), &sf, &br);
}

// 按钮矩形（5 个按钮）
static RECT btn_rect(int i) {
    RECT r;
    int w = i == 2 ? 92 : (i == 0 || i == 1 ? 88 : 64);
    r.left = 14 + i * (w + 8);
    r.right = r.left + w;
    r.top = 356;
    r.bottom = 388;
    return r;
}

static int hit_btn(POINT pt) {
    for (int i = 0; i < 5; ++i) {
        RECT r = btn_rect(i);
        if (pt.x >= r.left && pt.x < r.right && pt.y >= r.top && pt.y < r.bottom) return i;
    }
    return -1;
}

static int g_hover = -1;
static int g_title_hover_close = 0;  // 关闭按钮悬停

static void do_paint(HWND hwnd) {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(hwnd, &ps);
    RECT cr; GetClientRect(hwnd, &cr);
    int W = cr.right, H = cr.bottom;

    Gdiplus::Bitmap bmp(W, H, PixelFormat32bppARGB);
    Gdiplus::Graphics g(&bmp);
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    g.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAlias);

    // 背景
    g.Clear(C_BG);
    // 顶部金色细线
    {
        Gdiplus::LinearGradientBrush lg(Gdiplus::Point(0, 0), Gdiplus::Point(W, 0),
            Gdiplus::Color(0, 255, 205, 60), C_GOLD);
        g.FillRectangle(&lg, 0, 0, W, 2);
    }
    // 标题栏
    wchar_t title[64]; dec_title(title);
    draw_text(g, title, 16, 18, 17, C_GOLD, 1, Gdiplus::StringAlignmentNear);
    // 关闭按钮
    int cxs = W - 34, cys = 6, cws = 28, chs = 28;
    fill_round_rect(g, g_title_hover_close ? C_BTN_HOVER : C_BTN, cxs, cys, cws, chs, 6);
    draw_text(g, L"x", (float)(cxs + cws / 2), (float)(cys + 1), 16, C_TEXT, 1, Gdiplus::StringAlignmentCenter);

    // 面板
    fill_round_rect(g, C_PANEL, 12, 46, W - 24, H - 46 - 96, 8);

    // 按钮
    for (int i = 0; i < 5; ++i) {
        RECT r = btn_rect(i);
        fill_round_rect(g, g_hover == i ? C_BTN_HOVER : C_BTN, r.left, r.top, r.right - r.left, r.bottom - r.top, 8);
        wchar_t b[64]; dec_btn(b, i);
        draw_text(g, b, (float)((r.left + r.right) / 2), (float)(r.top + 4), 14, C_TEXT, 0, Gdiplus::StringAlignmentCenter);
    }

    Gdiplus::Graphics g2(dc);
    g2.DrawImage(&bmp, 0, 0);
    EndPaint(hwnd, &ps);
}

// ================= 窗口过程 =================
static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        HWND list = CreateWindowExW(0, L"LISTBOX", NULL,
            WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | LBS_NOTIFY | LBS_OWNERDRAWFIXED,
            24, 58, 452, 288, hwnd, (HMENU)(INT_PTR)ID_LIST, NULL, NULL);
        SendMessageW(list, LB_SETITEMHEIGHT, 0, 26);
        refresh_list(list);
        return 0;
    }
    case WM_MOUSEMOVE: {
        POINT pt = { (short)LOWORD(lp), (short)HIWORD(lp) };
        int h = hit_btn(pt);
        int cx = 0;
        RECT cr; GetClientRect(hwnd, &cr);
        if (pt.x >= cr.right - 34 && pt.x < cr.right - 6 && pt.y >= 6 && pt.y < 34) cx = 1;
        if (h != g_hover || cx != g_title_hover_close) {
            g_hover = h; g_title_hover_close = cx;
            InvalidateRect(hwnd, NULL, FALSE);
        }
        TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
        TrackMouseEvent(&tme);
        return 0;
    }
    case WM_MOUSELEAVE:
        if (g_hover != -1 || g_title_hover_close) {
            g_hover = -1; g_title_hover_close = 0;
            InvalidateRect(hwnd, NULL, FALSE);
        }
        return 0;
    case WM_LBUTTONUP: {
        POINT pt = { (short)LOWORD(lp), (short)HIWORD(lp) };
        RECT cr; GetClientRect(hwnd, &cr);
        if (pt.x >= cr.right - 34 && pt.x < cr.right - 6 && pt.y >= 6 && pt.y < 34) { DestroyWindow(hwnd); return 0; }
        int b = hit_btn(pt);
        switch (b) {
        case 0: load_dll_dialog(hwnd); break;
        case 1: { HMODULE h = get_selected(GetDlgItem(hwnd, ID_LIST));
                  if (h) FreeLibrary(h); refresh_list(GetDlgItem(hwnd, ID_LIST)); break; }
        case 2: { HMODULE h = get_selected(GetDlgItem(hwnd, ID_LIST));
                  if (h) hide_module(h); refresh_list(GetDlgItem(hwnd, ID_LIST)); break; }
        case 3: refresh_list(GetDlgItem(hwnd, ID_LIST)); break;
        case 4: DestroyWindow(hwnd); break;
        }
        return 0;
    }
    case WM_NCHITTEST: {
        // 标题栏区域可拖动
        POINT pt = { (short)LOWORD(lp), (short)HIWORD(lp) };
        ScreenToClient(hwnd, &pt);
        if (pt.y >= 0 && pt.y <= 40) return HTCAPTION;
        break;
    }
    case WM_DRAWITEM: {
        LPDRAWITEMSTRUCT di = (LPDRAWITEMSTRUCT)lp;
        if (di->CtlID == ID_LIST) {
            Gdiplus::Graphics g(di->hDC);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            if (di->itemID != (UINT)-1) {
                int sel = (di->itemState & ODS_SELECTED);
                if (sel) {
                    Gdiplus::SolidBrush br(Gdiplus::Color(255, 50, 50, 78));
                    g.FillRectangle(&br, di->rcItem.left, di->rcItem.top,
                                    di->rcItem.right - di->rcItem.left, di->rcItem.bottom - di->rcItem.top);
                }
                wchar_t name[MAX_PATH];
                SendMessageW(di->hwndItem, LB_GETTEXT, di->itemID, (LPARAM)name);
                const wchar_t* base = wcsrchr(name, L'\\');
                if (base) name[0] = 0, wcsncpy_s(name, MAX_PATH, base + 1, _TRUNCATE);
                Gdiplus::FontFamily ff(L"微软雅黑");
                Gdiplus::Font font(&ff, 13, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
                Gdiplus::SolidBrush br(sel ? C_GOLD : C_TEXT);
                Gdiplus::StringFormat sf;
                sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                g.DrawString(name, -1, &font,
                    Gdiplus::RectF((float)di->rcItem.left + 8, (float)di->rcItem.top,
                                   (float)(di->rcItem.right - di->rcItem.left),
                                   (float)(di->rcItem.bottom - di->rcItem.top)), &sf, &br);
            }
            return TRUE;
        }
        break;
    }
    case WM_PAINT:
        do_paint(hwnd);
        return 0;
    case WM_ERASEBKGND:
        return 1;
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
    if (!g_gdiplusToken) {
        Gdiplus::GdiplusStartupInput input;
        Gdiplus::GdiplusStartup(&g_gdiplusToken, &input, NULL);
    }
    wchar_t title[64]; dec_title(title);
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"MGBInjectorWnd";
    wc.hbrBackground = NULL;
    wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    RegisterClassW(&wc);

    g_wnd = CreateWindowExW(WS_EX_TOOLWINDOW, wc.lpszClassName, title,
        WS_POPUP | WS_VISIBLE, 200, 120, 500, 400, NULL, NULL, wc.hInstance, NULL);

    MSG m;
    while (GetMessageW(&m, NULL, 0, 0)) { TranslateMessage(&m); DispatchMessageW(&m); }
}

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
