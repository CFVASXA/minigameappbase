import subprocess, time, os, sys

# 启动游戏并抓退出码
os.environ['MGB_MODE'] = '31'
t0 = time.time()
p = subprocess.Popen(['D:/miniworldLauncher/minigameapp.exe'], cwd='D:/miniworldLauncher')
print(f'已启动 PID={p.pid}，等待退出...', flush=True)

# 轮询进程状态，直到退出
while True:
    code = p.poll()
    if code is not None:
        dur = time.time() - t0
        print(f'进程退出: ExitCode={code} (0x{code & 0xFFFFFFFF:08X}) 存活{dur:.0f}秒')
        break
    time.sleep(2)
