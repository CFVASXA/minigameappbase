"""分析 CK启动器.exe 和 Komodo dragon.dll 的字符串。"""
import pefile, re

for PATH, label in [
    (r"E:\CK-1.58.3\CK启动器-打开游戏管理员运行我.exe", "CK启动器"),
    (r"E:\CK-1.58.3\Komodo dragon.dll", "Komodo dragon.dll"),
    (r"E:\CK-1.58.3\过ACE\minigameappbase.dll", "过ACE/minigameappbase.dll"),
]:
    try:
        data = open(PATH, 'rb').read()
        print(f"\n{'='*60}\n{label}: {len(data)} B")
        pe = pefile.PE(PATH)
        # 宽字符串
        seen = set()
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data):
            s = m.group().decode('utf-16le', errors='replace')
            if any(k in s.lower() for k in ('mini', 'game', 'exe', 'dll', 'launch', 'start', 'admin', 'run', 'ace', 'iworld', 'createprocess', 'inject', 'load', 'apiid', 'login', 'komodo', 'bypass', 'patch', 'hook', 'hwid', 'process')):
                if s not in seen:
                    seen.add(s)
                    print(f"  W: {s}")
        # 窄字符串
        for m in re.finditer(rb"[\x20-\x7e]{5,}", data):
            s = m.group().decode()
            if any(k in s.lower() for k in ('mini', 'game', '.exe', '.dll', 'launch', 'start', 'admin', 'run', 'ace', 'iworld', 'createprocess', 'inject', 'load', 'apiid', 'login', 'komodo', 'bypass', 'patch', 'hook', 'hwid', 'process')):
                if s not in seen:
                    seen.add(s)
                    print(f"  A: {s}")
    except Exception as e:
        print(f"  ERROR: {e}")
