"""看 0x5d3fa0 函数返回后的间接调用（vtable），找 HWID 校验点。
函数返回类型看结尾 0x5d4b00..0x5d4d00。"""
import pefile, capstone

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

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
print("=== 函数结尾 0x5d4b00..0x5d4d20 ===")
for insn in md.disasm(bytes(img[0x5d4b00:0x5d4d20]), imgbase + 0x5d4b00):
    print(f"  {insn.address-imgbase:#x}: {insn.mnemonic:9s} {insn.op_str}")

# 找引用 0x5d3fa0 的指针（vtable/函数指针表）
print("\n=== 搜索 .data 里的函数指针 0x5d3fa0 ===")
import struct
val = struct.pack('<Q', imgbase + 0x5d3fa0)
# 扫描 .data 段
data_sec = None
for s in pe.sections:
    if s.Name.startswith(b'.data'):
        data_sec = s; break
blob = img[data_sec.VirtualAddress : data_sec.VirtualAddress + data_sec.Misc_VirtualSize]
idx = 0
count = 0
while count < 20:
    idx = blob.find(val, idx)
    if idx < 0: break
    rva = data_sec.VirtualAddress + idx
    print(f"  函数指针 0x5d3fa0 存于 RVA {rva:#x}")
    idx += 1
    count += 1
