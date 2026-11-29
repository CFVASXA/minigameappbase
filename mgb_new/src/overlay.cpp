// overlay.cpp —— 游戏内 Overlay（D3D9 为主 + D3D11 备用）
// 游戏 iworld.cfg 配置 RenderSystem API="D3D9"，主路径 Hook D3D9 Present；
// 另保留 D3D11 Hook 备用（游戏部分组件可能用 D3D11）。
#include "common.h"

// 欢迎语 XOR 混淆
#define XORKEY 0x5A
static void dec_welcome(wchar_t b[64]) {
    static const unsigned short e[] = { 0x6b78,0x8f94,0x4f25,0x7572,0x007a,0x0019,0x0011,0x007a,0x72b6,0x5bec,0x007a,0x001b,0x0019,0x001f };
    for (int i = 0; i < 14; i++) b[i] = (wchar_t)(e[i] ^ XORKEY);
    b[14] = 0;
}

// 欢迎语显示状态：显示 5 秒
static volatile LONG g_welcome_on = 1;
static DWORD g_welcome_start = 0;

static int g_show_welcome(void) {
    if (!g_welcome_on) return 0;
    if (g_welcome_start == 0) g_welcome_start = GetTickCount();
    if (GetTickCount() - g_welcome_start > 5000) { g_welcome_on = 0; return 0; }
    return 1;
}

// GDI 在窗口 DC 上绘制欢迎语（窗口模式下 Present 后叠加，下一帧会被覆盖再重画）
static void gdi_draw_welcome(HWND wnd) {
    HDC dc = GetDC(wnd);
    if (!dc) return;
    RECT cr; GetClientRect(wnd, &cr);
    wchar_t txt[64]; dec_welcome(txt);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(0xFF, 0xD7, 0x00));
    HFONT f = CreateFontW(38, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET,
                          0, 0, CLEARTYPE_QUALITY, 0, L"微软雅黑");
    HFONT old = (HFONT)SelectObject(dc, f);
    RECT rc = { 0, cr.bottom / 6, cr.right, cr.bottom / 3 };
    DrawTextW(dc, txt, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dc, old);
    DeleteObject(f);
    ReleaseDC(wnd, dc);
}

// ================= D3D9（主路径） =================
// SDK 无 d3d9.h，手动声明最小接口
typedef struct IDirect3D9 IDirect3D9;
typedef struct IDirect3DDevice9 IDirect3DDevice9;

typedef IDirect3D9* (WINAPI* Direct3DCreate9Fn)(UINT);
typedef HRESULT (STDMETHODCALLTYPE* D3D9CreateDeviceFn)(
    IDirect3D9*, UINT, UINT, HWND, DWORD, void*, IDirect3DDevice9**);
typedef HRESULT (STDMETHODCALLTYPE* D3D9PresentFn)(
    IDirect3DDevice9*, const RECT*, const RECT*, HWND, const void*);

static Direct3DCreate9Fn g_origD3DCreate = NULL;
static uint8_t g_d3dcreateOrig[32], g_d3dcreateTramp[64];
static D3D9CreateDeviceFn g_origCreateDevice9 = NULL;
static D3D9PresentFn g_origPresent9 = NULL;
static HWND g_d9wnd = NULL;

static HRESULT STDMETHODCALLTYPE Present9Detour(
    IDirect3DDevice9* dev, const RECT* src, const RECT* dst, HWND wnd, const void* dirty)
{
    HRESULT hr = g_origPresent9(dev, src, dst, wnd, dirty);
    if (g_show_welcome() && g_d9wnd) gdi_draw_welcome(g_d9wnd);
    return hr;
}

static HRESULT STDMETHODCALLTYPE CreateDevice9Detour(
    IDirect3D9* d3d, UINT adapter, UINT devtype, HWND wnd, DWORD flags,
    void* pp, IDirect3DDevice9** dev)
{
    HRESULT hr = g_origCreateDevice9(d3d, adapter, devtype, wnd, flags, pp, dev);
    if (SUCCEEDED(hr) && dev && *dev) {
        if (wnd) g_d9wnd = wnd;
        void** vtbl = *(void***)*dev;
        if (vtbl && vtbl[17] != (void*)Present9Detour) {
            g_origPresent9 = (D3D9PresentFn)vtbl[17];
            DWORD old;
            VirtualProtect(&vtbl[17], sizeof(void*), PAGE_READWRITE, &old);
            vtbl[17] = (void*)Present9Detour;
            VirtualProtect(&vtbl[17], sizeof(void*), old, &old);
            mlog("overlay: D3D9 Present 已 hook（游戏内 Overlay 就绪）");
        }
    }
    return hr;
}

static IDirect3D9* WINAPI Direct3DCreate9Detour(UINT sdk) {
    IDirect3D9* d3d = g_origD3DCreate(sdk);
    if (d3d) {
        void** vtbl = *(void***)d3d;
        if (vtbl && vtbl[16] != (void*)CreateDevice9Detour) {
            g_origCreateDevice9 = (D3D9CreateDeviceFn)vtbl[16];
            DWORD old;
            VirtualProtect(&vtbl[16], sizeof(void*), PAGE_READWRITE, &old);
            vtbl[16] = (void*)CreateDevice9Detour;
            VirtualProtect(&vtbl[16], sizeof(void*), old, &old);
            mlog("overlay: D3D9 CreateDevice 已 hook");
        }
    }
    return d3d;
}

// ================= D3D11（备用） =================
#include <d3d11.h>
#include <dxgi.h>
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")

typedef HRESULT (STDMETHODCALLTYPE* D3D11PresentFn)(void*, UINT, UINT);
typedef HRESULT (WINAPI* CreateSwapChainFn)(
    void*, int, HMODULE, UINT, const void*, UINT, UINT, const void*, void**, void**, void*, void**);

static D3D11PresentFn g_origPresent11 = NULL;
static CreateSwapChainFn g_origCreate11 = NULL;
static uint8_t g_create11Orig[32], g_create11Tramp[64];

static HRESULT STDMETHODCALLTYPE Present11Detour(void* self, UINT sync, UINT flags) {
    HRESULT hr = g_origPresent11(self, sync, flags);
    return hr;
}

static HRESULT WINAPI Create11Detour(
    void* pAdapter, int DriverType, HMODULE Software, UINT Flags,
    const void* pFeatureLevels, UINT FeatureLevels, UINT SDKVersion,
    const void* pSwapChainDesc, void** ppSwapChain, void** ppDevice,
    void* pFeatureLevel, void** ppImmediateContext)
{
    HRESULT hr = g_origCreate11(pAdapter, DriverType, Software, Flags, pFeatureLevels,
                                FeatureLevels, SDKVersion, pSwapChainDesc, ppSwapChain,
                                ppDevice, pFeatureLevel, ppImmediateContext);
    if (SUCCEEDED(hr) && ppSwapChain && *ppSwapChain) {
        void** vtbl = *(void***)*ppSwapChain;
        if (vtbl && vtbl[8] != (void*)Present11Detour) {
            g_origPresent11 = (D3D11PresentFn)vtbl[8];
            DWORD old;
            VirtualProtect(&vtbl[8], sizeof(void*), PAGE_READWRITE, &old);
            vtbl[8] = (void*)Present11Detour;
            VirtualProtect(&vtbl[8], sizeof(void*), old, &old);
            mlog("overlay: D3D11 Present 已 hook");
        }
    }
    return hr;
}

// ================= 安装 =================
void install_overlay(void) {
    // D3D9 主路径
    HMODULE d3d9 = GetModuleHandleA("d3d9.dll");
    if (!d3d9) d3d9 = LoadLibraryA("d3d9.dll");
    if (d3d9) {
        Direct3DCreate9Fn create = (Direct3DCreate9Fn)GetProcAddress(d3d9, "Direct3DCreate9");
        if (create) {
            size_t ol = 0, tl = 0;
            if (inline_hook((void*)create, (void*)Direct3DCreate9Detour, g_d3dcreateOrig, &ol, g_d3dcreateTramp, &tl)) {
                g_origD3DCreate = (Direct3DCreate9Fn)(intptr_t)g_d3dcreateTramp;
                mlogf("overlay: Direct3DCreate9 hook @%p", (void*)create);
            } else mlog("overlay: Direct3DCreate9 LDE 失败");
        }
    }
    // D3D11 备用
    HMODULE d3d11 = GetModuleHandleA("d3d11.dll");
    if (!d3d11) d3d11 = LoadLibraryA("d3d11.dll");
    if (d3d11) {
        CreateSwapChainFn create = (CreateSwapChainFn)GetProcAddress(d3d11, "D3D11CreateDeviceAndSwapChain");
        if (create) {
            size_t ol = 0, tl = 0;
            if (inline_hook((void*)create, (void*)Create11Detour, g_create11Orig, &ol, g_create11Tramp, &tl)) {
                g_origCreate11 = (CreateSwapChainFn)(intptr_t)g_create11Tramp;
                mlogf("overlay: D3D11CreateDeviceAndSwapChain hook @%p", (void*)create);
            }
        }
    }
}
