"""分析 MicroMiniNew.exe (launcher) 的启动逻辑：找它如何启动游戏、传什么参数。"""
import pefile, capstone, re

PATH = r"E:\miniworldLauncher\MicroMiniNew.exe"
pe = pefile.PE(PATH)
imgbase = pe.OPTIONAL_HEADER.ImageBase
data = open(PATH, 'rb').read()
print(f"MicroMiniNew.exe: {len(data)} B, imagebase {imgbase:#x}")

# 提取所有字符串
print("\n=== 关键字符串 ===")
for m in re.finditer(rb"[\x20-\x7e]{4,}", data):
    s = m.group().decode()
    if any(k in s for k in ('minigame', 'MiniGame', 'exe', 'CreateProcess', '命令行', '参数', '.exe', 'apiid', 'Launch', 'launch', 'cmd', 'arg', 'param')):
        print(f"  {s}")

# 段
print("\n=== 段 ===")
for s in pe.sections:
    print(f"  {s.Name.rstrip(bytes([0])).decode(errors='replace'):10s} VA={s.VirtualAddress:#x} VS={s.Misc_VirtualSize:#x} Ent={s.get_entropy():.2f}")
