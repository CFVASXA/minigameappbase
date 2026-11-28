"""读 0x5d3fa0 函数引用的字符串，确认 MachineGuid 是否绑定硬件指纹。"""
import pefile

PATH = r"E:\miniworldLauncher\libiworld.dll"
pe = pefile.PE(PATH)
data = open(PATH, 'rb').read()

def rva2off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

def read_ascii(rva):
    off = rva2off(rva)
    if off is None: return None
    end = data.find(b'\x00', off)
    if end < 0 or end - off > 100: return None
    return data[off:end].decode('ascii', errors='replace')

def read_wide(rva):
    off = rva2off(rva)
    if off is None: return None
    end = data.find(b'\x00\x00', off)
    if end < 0 or end - off > 200: return None
    return data[off:end].decode('utf-16le', errors='replace')

# 0x5d3fa0 函数里引用的字符串 RVA（从反汇编提取）
strs = {
    0x155c568: "0x5d3fe8 lea rax -> ",
    0x155c718: "0x5d402e lea rax -> ",
    0x155c780: "0x5d409c lea rdx -> (可能是 SOFTWARE\\Microsoft\\Cryptography)",
    0x155c7a0: "0x5d40eb lea rdx -> (可能是 MachineGuid)",
    0x155c800: "0x5d4362 movsd -> ",
    0x155c810: "0x5d43c8 lea rdx -> ",
    0x155c850: "0x5d43f2 lea rdx -> (MachineGuid)",
}
for rva, label in sorted(strs.items()):
    a = read_ascii(rva)
    w = read_wide(rva)
    print(f"{label} {rva:#x}")
    print(f"    ascii: {a!r}")
    print(f"    wide: {w!r}")
