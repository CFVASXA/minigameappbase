"""解析调用者里两个间接 call 的目标，确认 HWID 的消费/上报路径。"""
import pefile, struct

PATH = r"E:\miniworldLauncher\libiworld.dll"
pe = pefile.PE(PATH)
imgbase = pe.OPTIONAL_HEADER.ImageBase
data = open(PATH, 'rb').read()

img = bytearray(pe.OPTIONAL_HEADER.SizeOfImage)
img[:len(data)] = data[:min(len(data), len(img))]
for s in pe.sections:
    off = s.PointerToRawData; va = s.VirtualAddress
    sz = min(s.SizeOfRawData, s.Misc_VirtualSize or s.SizeOfRawData)
    img[va:va+sz] = data[off:off+sz]

def rva2off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

def qword(rva):
    off = rva2off(rva)
    if off is None: return None
    return struct.unpack('<Q', data[off:off+8])[0]

# call [rip+disp] 目标槽位
for name, next_insn, disp in [
    ("call@0x5d3055 (string op)", 0x5d305b, 0xf56aad),
    ("call@0x5d3067 (report)",   0x5d306d, 0xf55d5b),
]:
    slot = (imgbase + next_insn + disp) & 0xFFFFFFFFFFFFFFFF
    slot_rva = slot - imgbase
    val = qword(slot_rva)
    print(f"{name}: IAT槽 RVA {slot_rva:#x} = {val:#x}" + (f" (目标 RVA {val-imgbase:#x})" if val else ""))

# 导出表查 0x5d3fa0 是否导出
print("\n=== 导出表里与 hwid/device/machine 相关的 ===")
if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
    for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        n = e.name.decode('ascii', 'ignore') if e.name else ''
        if any(k in n.lower() for k in ('hwid','device','machine','guid','serial','finger')):
            print(f"  {n} @ RVA {e.address:#x}")
else:
    print("  无导出目录")

# 找 0x5d3010 的调用者（谁调用这个 report 封装）
print("\n=== call 0x5d3010 的调用点 ===")
base_va = imgbase + 0x5d3010
for s in pe.sections:
    if not (s.Characteristics & 0x20000000):
        continue
    blob = img[s.VirtualAddress : s.VirtualAddress + s.Misc_VirtualSize]
    va = s.VirtualAddress
    off = 0
    while off < len(blob) - 5:
        if blob[off] == 0xE8:
            rel = struct.unpack('<i', bytes(blob[off+1:off+5]))[0]
            dst = imgbase + va + off + 5 + rel
            if dst == base_va:
                print(f"  {imgbase+va+off-imgbase:#x}")
        off += 1
