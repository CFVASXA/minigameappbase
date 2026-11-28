"""提取 过ACE/minigameappbase.dll 里 Ordinal1 引用的所有字符串精确内容。"""
import pefile

PATH = r"E:\CK-1.58.3\过ACE\minigameappbase.dll"
pe = pefile.PE(PATH)
imgbase = pe.OPTIONAL_HEADER.ImageBase
data = open(PATH, 'rb').read()

def rva2off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

def read_wide(rva):
    off = rva2off(rva)
    if off is None: return None
    end = data.find(b'\x00\x00', off)
    if end < 0 or end - off > 200: return None
    return data[off:end].decode('utf-16le', errors='replace')

def read_ascii(rva):
    off = rva2off(rva)
    if off is None: return None
    end = data.find(b'\x00', off)
    if end < 0 or end - off > 200: return None
    return data[off:end].decode('ascii', errors='replace')

# Ordinal1 里的关键 RIP 引用目标
targets = {
    0x14ba0: "lea r8 @0x1339 (弹窗标题?)",
    0x14bb0: "lea rdx @0x1340 (弹窗文本?)",
    0x14bc0: "lea rcx @0x134f (libiworld.dll?)",
    0x14bd0: "lea r8 @0x1361 (失败标题?)",
    0x14bd8: "lea rdx @0x1368 (失败文本?)",
    0x14bc0: "lea rdx @0x13a8 (字符串1)",
    0x14c00: "lea rdx @0x13d1 (字符串2, 0xa1长度?)",
    0x14ba8: "lea rdx @0x1428",
    0x14cd0: "lea r8 @0x1444 (apiid=110?)",
}
for rva, label in sorted(targets.items()):
    w = read_wide(rva)
    a = read_ascii(rva)
    print(f"{rva:#x} {label}")
    print(f"    wide: {w!r}")
    print(f"    ascii: {a!r}")

# dump .rdata 全部字符串
print("\n=== .rdata 全字符串 ===")
import re
for m in re.finditer(rb"[\x20-\x7e]{4,}", data):
    s = m.group().decode()
    print(f"  {s}")
