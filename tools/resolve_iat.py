"""解析 libiworld 0x5d4478 的 call [rip+disp] 目标 0x181528038 是哪个模块的 IAT。
直接读 IAT 槽的 thunk 地址，再查该地址属于哪个已加载模块（静态：看 import 表）。"""
import pefile

PATH = r"E:\miniworldLauncher\libiworld.dll"
pe = pefile.PE(PATH)
imgbase = pe.OPTIONAL_HEADER.ImageBase
data = open(PATH, 'rb').read()

def rva2off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

# IAT 槽 0x181528038 -> RVA 0x1528038
rva = 0x1528038
off = rva2off(rva)
print(f"IAT 槽 RVA {rva:#x} -> 文件偏移 {off:#x}")
# 读 8 字节（原始 thunk，PE 文件里通常是序号或名字 RVA）
import struct
val = struct.unpack('<Q', data[off:off+8])[0]
print(f"  thunk 值 = {val:#x}")

# 查这个 import 槽属于哪个 DLL 的哪个函数
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode(errors='replace')
    for imp in entry.imports:
        if imp.address == imgbase + rva:
            name = imp.name.decode(errors='replace') if imp.name else f"ord{imp.ordinal}"
            print(f"  -> {dll}!{name}")
