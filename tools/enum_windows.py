import ctypes, ctypes.wintypes as wt, time, subprocess, sys

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

EnumWindowsProc = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

def get_windows_for_pid(pid):
    results = []
    def cb(hwnd, lparam):
        pid2 = wt.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid2))
        if pid2.value == pid:
            length = user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            visible = user32.IsWindowVisible(hwnd)
            results.append((hwnd, visible, buf.value))
        return True
    user32.EnumWindows(EnumWindowsProc(cb), 0)
    return results

# 找游戏进程
pid = None
for line in subprocess.check_output(['tasklist','/FI','IMAGENAME eq minigameapp.exe','/FO','CSV']).decode('gbk','ignore').splitlines()[1:]:
    parts = line.split('","')
    if len(parts) >= 2:
        pid = int(parts[1].replace('"','').strip())
        break

if pid is None:
    print("游戏进程未运行")
    sys.exit(0)

print(f"游戏 PID={pid}，枚举窗口：")
for hwnd, vis, title in get_windows_for_pid(pid):
    if title.strip():
        print(f"  HWND={hwnd} 可见={bool(vis)} 标题='{title}'")
