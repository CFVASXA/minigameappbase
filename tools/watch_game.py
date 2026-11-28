import ctypes, ctypes.wintypes as wt, time, subprocess, sys, os

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
EnumWindowsProc = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

def get_windows(pid):
    results = []
    def cb(hwnd, lparam):
        pid2 = wt.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid2))
        if pid2.value == pid:
            n = user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, buf, n + 1)
            vis = user32.IsWindowVisible(hwnd)
            if buf.value.strip():
                results.append((hwnd, bool(vis), buf.value))
        return True
    user32.EnumWindows(EnumWindowsProc(cb), 0)
    return results

def find_pid():
    try:
        out = subprocess.check_output(['tasklist','/FI','IMAGENAME eq minigameapp.exe','/FO','CSV']).decode('gbk','ignore')
        for line in out.splitlines()[1:]:
            parts = line.split('","')
            if len(parts) >= 2:
                return int(parts[1].replace('"','').strip())
    except Exception as e:
        pass
    return None

# 启动游戏
os.environ['MGB_MODE'] = '31'
subprocess.Popen(['D:/miniworldLauncher/minigameapp.exe'], cwd='D:/miniworldLauncher')
print('已启动，开始监控（每10秒）...')
start = time.time()
for i in range(30):
    time.sleep(10)
    pid = find_pid()
    if pid is None:
        print(f'[{int(time.time()-start)}s] 进程已退出')
        break
    wins = get_windows(pid)
    titles = [t for _,_,t in wins if t]
    print(f'[{int(time.time()-start)}s] 存活 PID={pid} 窗口数={len(titles)} 标题={titles}')
