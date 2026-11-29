// log.c —— 日志（写入游戏目录 mgb_new.log，缓存句柄避免高频开关文件）
#include "common.h"

static HANDLE g_log = NULL;
static CRITICAL_SECTION g_log_cs;
static volatile LONG g_log_cs_init = 0;

static HANDLE log_handle(void) {
    if (InterlockedCompareExchange(&g_log_cs_init, 1, 0) == 0)
        InitializeCriticalSection(&g_log_cs);
    if (g_log == NULL) {
        EnterCriticalSection(&g_log_cs);
        if (g_log == NULL) {
            char path[MAX_PATH];
            GetModuleFileNameA(NULL, path, MAX_PATH);
            char* slash = strrchr(path, '\\');
            if (slash) *(slash + 1) = 0;
            strcat_s(path, MAX_PATH, "mgb_new.log");
            g_log = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (g_log == INVALID_HANDLE_VALUE) g_log = NULL;
        }
        LeaveCriticalSection(&g_log_cs);
    }
    return g_log;
}

void mlog(const char* msg) {
    HANDLE h = log_handle();
    if (!h) return;
    SYSTEMTIME st; GetLocalTime(&st);
    char buf[768];
    int n = sprintf_s(buf, sizeof(buf), "[%02u:%02u:%02u] %s\r\n",
                      st.wHour, st.wMinute, st.wSecond, msg);
    DWORD w = 0;
    EnterCriticalSection(&g_log_cs);
    SetFilePointer(h, 0, NULL, FILE_END);
    WriteFile(h, buf, (DWORD)n, &w, NULL);
    LeaveCriticalSection(&g_log_cs);
}

void mlogf(const char* fmt, ...) {
    char buf[768];
    va_list ap; va_start(ap, fmt);
    vsprintf_s(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    mlog(buf);
}
