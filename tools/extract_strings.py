"""提取 gate 函数里所有弹窗字符串 + 检测函数逻辑。"""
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

def read_cstr_wide(rva):
    off = rva2off(rva)
    if off is None: return None
    end = data.find(b"\x00\x00", off)
    if end < 0: return None
    return data[off:end].decode('utf-16le', errors='replace')

# gate 函数里的弹窗字符串 RIP-relative 引用:
# 0x5deff5 lea r8, [rip+0xf7eb24]  -> 标题1, rva = 0x5deff5+7+0xf7eb24 = 0x155db20
# 0x5deffc lea rdx, [rip+0xf7eb2d]  -> 文本1
for label, base, disp in [
    ("检测1-标题", 0x5deff5, 0xf7eb24),
    ("检测1-文本", 0x5deffc, 0xf7eb2d),
    ("检测2-标题", 0x5df02b, 0xf7eaee),
    ("检测2-文本", 0x5df032, 0xf7eb37),
    ("检测3-标题", 0x5df055, 0xf7eac4),
    ("检测3-文本", 0x5df05c, 0xf7eb5d),
]:
    rva = (base + 7 + disp) & 0xffffffff
    s = read_cstr_wide(rva)
    print(f"{label} @{rva:#x} = {s!r}")

# 58137e MessageBoxW: r8=标题 rip+0xfd2385, rdx=文本 rip+0xfd239e
for label, base, disp in [
    ("ACE错误-标题", 0x581384, 0xfd2385),
    ("ACE错误-文本", 0x58138b, 0xfd239e),
]:
    rva = (base + 7 + disp) & 0xffffffff
    s = read_cstr_wide(rva)
    print(f"{label} @{rva:#x} = {s!r}")