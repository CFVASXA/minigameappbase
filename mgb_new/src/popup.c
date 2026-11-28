// popup.c —— 弹窗拦截：hook MessageBoxW 屏蔽 Security Error 弹窗
#include "common.h"

typedef int (WINAPI* MessageBoxW_fn)(HWND, LPCWSTR, LPCWSTR, UINT);
static MessageBoxW_fn g_realMsgBox = NULL;
static uint8_t g_msgboxOrig[32], g_msgboxTramp[64];

// 拦截目标：Security Error / Security component error 弹窗（不影响游戏，只是烦）
static int WINAPI MessageBoxDetour(HWND h, LPCWSTR text, LPCWSTR cap, UINT type) {
    if (cap && !_wcsicmp(cap, L"Security Error")) {
        mlog("弹窗拦截: Security Error 已屏蔽");
        return IDOK;
    }
    if (text && wcsstr(text, L"Security component error")) {
        mlog("弹窗拦截: Security component error 已屏蔽");
        return IDOK;
    }
    if (text && wcsstr(text, L"ACE-Base64.dll")) {
        mlog("弹窗拦截: ACE-Base64 损坏提示已屏蔽");
        return IDOK;
    }
    return g_realMsgBox(h, text, cap, type);
}

void install_popup_block(void) {
    HMODULE u = GetModuleHandleA("user32.dll");
    if (!u) u = LoadLibraryA("user32.dll");
    MessageBoxW_fn mb = u ? (MessageBoxW_fn)GetProcAddress(u, "MessageBoxW") : NULL;
    if (!mb) { mlog("弹窗拦截: MessageBoxW 未找到"); return; }
    size_t ol = 0, tl = 0;
    if (inline_hook((void*)mb, (void*)MessageBoxDetour, g_msgboxOrig, &ol, g_msgboxTramp, &tl)) {
        g_realMsgBox = (MessageBoxW_fn)(intptr_t)g_msgboxTramp;
        mlogf("弹窗拦截: MessageBoxW hook @%p", (void*)mb);
    } else mlog("弹窗拦截: MessageBoxW LDE 失败");
}
