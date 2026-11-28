"""看 libiworld 0x5d4470 附近，确认 RegQueryValueExW call 的真实目标模块。"""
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

# 反汇编 0x5d4440 .. 0x5d44f0，看 MachineGuid 读取函数
print("=== MachineGuid 读取函数 0x5d3fa0 附近的关键段 0x5d4440..0x5d44f0 ===")
for insn in md.disasm(bytes(img[0x5d4440:0x5d44f0]), imgbase + 0x5d4440):
    line = f"  {insn.address-imgbase:#x}: {insn.mnemonic:9s} {insn.op_str}"
    # 解析 call [rip+disp] 目标
    if insn.mnemonic == 'call':
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                eff = insn.address + insn.size + op.mem.disp
                line += f"   -> 目标 {eff:#x}"
    print(line)