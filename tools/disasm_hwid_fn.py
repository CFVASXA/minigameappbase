"""反汇编 0x5d3fa0 函数入口，看 MachineGuid 读取的完整调用链。"""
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

def disp_target(insn):
    """返回 rip-relative 目标地址，否则 None"""
    for op in insn.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            return insn.address + insn.size + op.mem.disp
    return None

# 反汇编 0x5d3fa0 到 0x5d4440（函数前半段，找 RegOpenKeyExW 和字符串加载）
print("=== 0x5d3fa0 .. 0x5d4440 ===")
for insn in md.disasm(bytes(img[0x5d3fa0:0x5d4440]), imgbase + 0x5d3fa0):
    line = f"  {insn.address-imgbase:#x}: {insn.mnemonic:9s} {insn.op_str}"
    t = disp_target(insn)
    if t is not None:
        line += f"   ; -> {t-imgbase:#x}"
    print(line)
