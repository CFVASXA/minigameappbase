// log.c —— 日志（写入游戏目录 mgb_new.log）
#include "common.h"

void mlog(const char* msg) {
    char path[MAX_PATH];
    GetModuleFileNameA(NULL, path, MAX_PATH);
    char* slash = strrchr(path, '\\');
    if (slash) *(slash + 1) = 0;
    strcat_s(path, MAX_PATH, "mgb_new.log");
    HANDLE h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    SetFilePointer(h, 0, NULL, FILE_END);
    SYSTEMTIME st; GetLocalTime(&st);
    char buf[768];
    int n = sprintf_s(buf, sizeof(buf), "[%02u:%02u:%02u] %s\r\n",
                      st.wHour, st.wMinute, st.wSecond, msg);
    DWORD w = 0; WriteFile(h, buf, (DWORD)n, &w, NULL);
    CloseHandle(h);
}

void mlogf(const char* fmt, ...) {
    char buf[768];
    va_list ap; va_start(ap, fmt);
    vsprintf_s(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    mlog(buf);
}
