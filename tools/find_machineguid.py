"""搜索 libiworld 里所有对 "MachineGuid" 字符串的引用，找 HWID 校验点。"""
import pefile, capstone

PATH = r"E:\miniworldLauncher\libiworld.dll"
pe = pefile.PE(PATH)
imgbase = pe.OPTIONAL_HEADER.ImageBase
data = open(PATH, 'rb').read()

# 1. 找宽字符串 "MachineGuid" 的 RVA
needle = "MachineGuid".encode('utf-16le')
idx = data.find(needle)
print("MachineGuid 宽字符串 文件偏移:", idx)
# 转 RVA
for s in pe.sections:
    if s.PointerToRawData <= idx < s.PointerToRawData + s.SizeOfRawData:
        str_rva = s.VirtualAddress + (idx - s.PointerToRawData)
        print(f"  RVA = {str_rva:#x}")
        break

img = bytearray(pe.OPTIONAL_HEADER.SizeOfImage)
img[:len(data)] = data[:min(len(data), len(img))]
for s in pe.sections:
    off = s.PointerToRawData; va = s.VirtualAddress
    sz = min(s.SizeOfRawData, s.Misc_VirtualSize or s.SizeOfRawData)
    img[va:va+sz] = data[off:off+sz]

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

# 2. 找所有 lea [rip+disp] 引用这个字符串的位置
refs = []
text = pe.sections[0]
for insn in md.disasm(bytes(img[text.VirtualAddress:text.VirtualAddress+text.Misc_VirtualSize]), imgbase + text.VirtualAddress):
    if insn.mnemonic in ('lea', 'mov'):
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                tgt = insn.address + insn.size + op.mem.disp
                if tgt - imgbase == str_rva:
                    refs.append(insn.address - imgbase)

print(f"\n引用 MachineGuid 字符串的位置（共 {len(refs)} 处）:")
for r in refs:
    print(f"  {r:#x}")
