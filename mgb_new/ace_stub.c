// ace_stub.c —— 最小有效 PE，替代损坏的 ACE-Base64.dll
// 作用：让系统 loader（延迟加载依赖）能成功加载，消除 0xc000012f「损坏的映像」弹窗。
// 游戏代码的 LoadLibraryW(ACE-Base64.dll) 已被「过 ACE load」补丁拦截，不会真正调用本 DLL 的导出。
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID lpReserved) {
    (void)h; (void)reason; (void)lpReserved;
    return TRUE;
}
