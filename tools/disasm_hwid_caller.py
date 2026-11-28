"""反汇编 HWID 采集函数的唯一调用点 0x5d303c 所在函数，看返回值如何被校验/消费。"""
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
md.detail = True

# 从调用点向前找函数起始（扫描 prologue 边界），再向后反汇编一段
start = 0x5d2fe0
end = 0x5d3120
print("=== 调用者函数 0x5d2fe0..0x5d3120（含 0x5d303c call） ===")
for insn in md.disasm(bytes(img[start:end]), imgbase + start):
    mark = " <== CALL HWID" if insn.address - imgbase == 0x5d303c else ""
    print(f"  {insn.address-imgbase:#x}: {insn.mnemonic:9s} {insn.op_str}{mark}")
