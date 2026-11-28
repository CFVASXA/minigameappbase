"""反汇编 MachineGuid 读取函数完整逻辑 0x5d3fa0..0x5d4d00，找随机化后的校验点。"""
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
print("=== 0x5d44f0 .. 0x5d47d0 (读值之后的处理) ===")
for insn in md.disasm(bytes(img[0x5d44f0:0x5d47d0]), imgbase + 0x5d44f0):
    print(f"  {insn.address-imgbase:#x}: {insn.mnemonic:9s} {insn.op_str}")