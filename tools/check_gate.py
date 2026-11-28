"""反汇编 gate 函数 0x5defe0 (安全组件验证)，看它的完整逻辑和返回值。"""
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
print("=== gate 函数 0x5defe0 .. 0x5df155 ===")
for insn in md.disasm(bytes(img[0x5defe0:0x5df160]), imgbase + 0x5defe0):
    print(f"  {insn.address-imgbase:#x}: {insn.mnemonic:9s} {insn.op_str}")