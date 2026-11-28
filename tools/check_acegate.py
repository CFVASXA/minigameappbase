"""核验 ACE flag gate patch 的跳转位移。原 je 0x58139f 是 6 字节(0F 84 rel32)，
我们改成 E9 rel32 + 90。需要确认 rel32 正确跳到 0x58139f。"""
import pefile, capstone

PATH = r"E:\miniworldLauncher\libiworld.dll"
pe = pefile.PE(PATH)
imgbase = pe.OPTIONAL_HEADER.ImageBase
data = open(PATH, 'rb').read()

def rva2off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

img = bytearray(pe.OPTIONAL_HEADER.SizeOfImage)
img[:len(data)] = data[:min(len(data), len(img))]
for s in pe.sections:
    off = s.PointerToRawData; va = s.VirtualAddress
    sz = min(s.SizeOfRawData, s.Misc_VirtualSize or s.SizeOfRawData)
    img[va:va+sz] = data[off:off+sz]

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
# 反汇编 0x581280 .. 0x5813a0，看清整个 ACE 错误块
print("=== 0x581280 .. 0x5813b0 (ACE fatal block) ===")
for insn in md.disasm(bytes(img[0x581280:0x5813b0]), imgbase + 0x581280):
    print(f"  {insn.address-imgbase:#x}: {insn.mnemonic:9s} {insn.op_str}")