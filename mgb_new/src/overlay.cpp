// overlay.c —— D3D11 游戏内 Overlay：Hook Present，在游戏画面上直接渲染欢迎语
#include "common.h"
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <dwrite.h>
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "d2d1.lib")
#pragma comment(lib, "dwrite.lib")

// 欢迎语 XOR 混淆
#define XORKEY 0x5A
static void dec_welcome(wchar_t b[64]) {
    static const unsigned short e[] = { 0x6b78,0x8f94,0x4f25,0x7572,0x007a,0x0019,0x0011,0x007a,0x72b6,0x5bec,0x007a,0x001b,0x0019,0x001f };
    for (int i = 0; i < 14; i++) b[i] = (wchar_t)(e[i] ^ XORKEY);
    b[14] = 0;
}

// ================= D2D/DWrite 渲染对象 =================
static ID2D1Factory* g_d2d = NULL;
static IDWriteFactory* g_dwrite = NULL;
static IDWriteTextFormat* g_tf = NULL;

// 欢迎语显示状态：显示 3 秒
static volatile LONG g_welcome_on = 1;
static DWORD g_welcome_start = 0;

// ================= Hook 相关 =================
typedef HRESULT (STDMETHODCALLTYPE* PresentFn)(void*, UINT, UINT);
static PresentFn g_origPresent = NULL;

typedef HRESULT (WINAPI* CreateSwapChainFn)(
    void*, int, HMODULE, UINT, const void*, UINT, UINT, const void*, void**, void**, void*, void**);
static CreateSwapChainFn g_origCreate = NULL;
static uint8_t g_createOrig[32], g_createTramp[64];

static int g_show_welcome(void) {
    if (!g_welcome_on) return 0;
    if (g_welcome_start == 0) g_welcome_start = GetTickCount();
    if (GetTickCount() - g_welcome_start > 5000) {   // 显示 5 秒
        g_welcome_on = 0;
        return 0;
    }
    return 1;
}

// 渲染欢迎语到 swapchain back buffer
static void render_welcome(IDXGISwapChain* sc) {
    if (!g_show_welcome()) return;
    if (!g_d2d || !g_dwrite || !g_tf) return;

    static volatile LONG g_render_count = 0;
    long rc0 = InterlockedIncrement(&g_render_count);

    IDXGISurface* surf = NULL;
    HRESULT hrGet = sc->GetBuffer(0, __uuidof(IDXGISurface), (void**)&surf);
    if (FAILED(hrGet)) { if (rc0 <= 3) mlogf("overlay: GetBuffer 失败 0x%08X", (unsigned)hrGet); return; }

    ID2D1RenderTarget* rt = NULL;
    D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties(
        D2D1_RENDER_TARGET_TYPE_DEFAULT,
        D2D1::PixelFormat(DXGI_FORMAT_UNKNOWN, D2D1_ALPHA_MODE_PREMULTIPLIED));
    HRESULT hrRT = g_d2d->CreateDxgiSurfaceRenderTarget(surf, &props, &rt);
    if (FAILED(hrRT)) { if (rc0 <= 3) mlogf("overlay: CreateRenderTarget 失败 0x%08X", (unsigned)hrRT); surf->Release(); return; }

    ID2D1SolidColorBrush* brush = NULL;
    rt->CreateSolidColorBrush(D2D1::ColorF(0xFFD700, 1.0f), &brush);  // 金色

    wchar_t txt[64]; dec_welcome(txt);
    DXGI_SWAP_CHAIN_DESC sd; sc->GetDesc(&sd);
    D2D1_RECT_F rc = D2D1::RectF(0, (FLOAT)sd.BufferDesc.Height * 0.18f,
                                 (FLOAT)sd.BufferDesc.Width, (FLOAT)sd.BufferDesc.Height * 0.32f);

    rt->BeginDraw();
    rt->SetTransform(D2D1::Matrix3x2F::Identity());
    rt->DrawText(txt, (UINT32)wcslen(txt), g_tf, rc, brush,
                 D2D1_DRAW_TEXT_OPTIONS_NONE, DWRITE_MEASURING_MODE_NATURAL);
    HRESULT hrEnd = rt->EndDraw();
    if (rc0 <= 3) mlogf("overlay: 欢迎语渲染第 %ld 帧 %ux%u EndDraw=0x%08X",
                        rc0, sd.BufferDesc.Width, sd.BufferDesc.Height, (unsigned)hrEnd);
    brush->Release();
    rt->Release();
    surf->Release();
}

// ================= Present detour =================
static HRESULT STDMETHODCALLTYPE PresentDetour(void* self, UINT sync, UINT flags) {
    if (g_welcome_on) render_welcome((IDXGISwapChain*)self);
    return g_origPresent(self, sync, flags);
}

// ================= D3D11CreateDeviceAndSwapChain detour =================
static HRESULT WINAPI CreateDetour(
    void* pAdapter, int DriverType, HMODULE Software, UINT Flags,
    const void* pFeatureLevels, UINT FeatureLevels, UINT SDKVersion,
    const void* pSwapChainDesc, void** ppSwapChain, void** ppDevice,
    void* pFeatureLevel, void** ppImmediateContext)
{
    HRESULT hr = g_origCreate(pAdapter, DriverType, Software, Flags, pFeatureLevels,
                              FeatureLevels, SDKVersion, pSwapChainDesc, ppSwapChain,
                              ppDevice, pFeatureLevel, ppImmediateContext);
    if (SUCCEEDED(hr) && ppSwapChain && *ppSwapChain) {
        IDXGISwapChain* sc = (IDXGISwapChain*)*ppSwapChain;
        void** vtbl = *(void***)sc;
        if (vtbl && vtbl[8] != (void*)PresentDetour) {
            if (!g_origPresent) g_origPresent = (PresentFn)vtbl[8];
            DWORD old;
            VirtualProtect(&vtbl[8], sizeof(void*), PAGE_READWRITE, &old);
            vtbl[8] = (void*)PresentDetour;
            VirtualProtect(&vtbl[8], sizeof(void*), old, &old);
            mlog("overlay: Present 已 hook（游戏内 Overlay 就绪）");
        }
        // 初始化 D2D/DWrite
        if (!g_d2d) {
            D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &g_d2d);
            DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                                (IUnknown**)&g_dwrite);
            if (g_dwrite) {
                g_dwrite->CreateTextFormat(L"微软雅黑", NULL, DWRITE_FONT_WEIGHT_BOLD,
                    DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 34.0f, L"zh-cn", &g_tf);
                if (g_tf) {
                    g_tf->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
                    g_tf->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
                }
            }
        }
    }
    return hr;
}

// ================= 安装 =================
void install_overlay(void) {
    HMODULE d3d11 = GetModuleHandleA("d3d11.dll");
    if (!d3d11) d3d11 = LoadLibraryA("d3d11.dll");
    if (!d3d11) { mlog("overlay: d3d11 未找到"); return; }
    CreateSwapChainFn create = (CreateSwapChainFn)GetProcAddress(d3d11, "D3D11CreateDeviceAndSwapChain");
    if (!create) { mlog("overlay: D3D11CreateDeviceAndSwapChain 未找到"); return; }
    size_t ol = 0, tl = 0;
    if (inline_hook((void*)create, (void*)CreateDetour, g_createOrig, &ol, g_createTramp, &tl)) {
        g_origCreate = (CreateSwapChainFn)(intptr_t)g_createTramp;
        mlogf("overlay: D3D11CreateDeviceAndSwapChain hook @%p", (void*)create);
    } else mlog("overlay: D3D11CreateDeviceAndSwapChain LDE 失败");
}
