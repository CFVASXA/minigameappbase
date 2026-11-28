import pefile, re
p = r"D:\miniworldLauncher\MicroMiniNew.exe"
pe = pefile.PE(p)
data = open(p, 'rb').read()
imgbase = pe.OPTIONAL_HEADER.ImageBase

def off2rva(off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return s.VirtualAddress + (off - s.PointerToRawData)
    return None

print("=== 关键字符串定位 ===")
for kw in [b'StartGame', b'hello-miniworld', b'apiid', b'token=', b'minigameapp', b'iworldpc', b'.exe']:
    idx = data.find(kw)
    if idx >= 0:
        rva = off2rva(idx)
        print(f"  {kw.decode():16s} off={idx:#x} rva={rva:#x}" if rva else f"  {kw.decode():16s} off={idx:#x}")

print("\n=== CreateProcess/ShellExecute 导入 ===")
if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        for i in d.imports:
            if i.name and any(k in i.name.decode() for k in ['CreateProcess', 'ShellExecute']):
                print(f"  {d.dll.decode()}!{i.name.decode()}")

print("\n=== 所有可见字符串里的 exe/dll 名 ===")
strs = set(re.findall(rb'[\x20-\x7e]{4,}', data))
for s in sorted(strs):
    t = s.decode('ascii', 'ignore')
    if t.lower().endswith('.exe') or t.lower().endswith('.dll'):
        print(f"  {t}")
