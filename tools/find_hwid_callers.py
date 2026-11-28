"""找调用 MachineGuid 读取函数(0x5d3fa0)的所有位置，看返回值如何被使用/校验。"""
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

TARGET = imgbase + 0x5d3fa0
text = pe.sections[0]
calls = []
for insn in md.disasm(bytes(img[text.VirtualAddress:text.VirtualAddress+text.Misc_VirtualSize]), imgbase + text.VirtualAddress):
    if insn.mnemonic == 'call':
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_IMM and op.imm == TARGET:
                calls.append(insn.address - imgbase)

print(f"调用 MachineGuid读取函数(0x5d3fa0)的位置（共 {len(calls)} 处）:")
for c in calls:
    print(f"  {c:#x}")

# 反汇编第一个调用者看返回值如何用
if calls:
    c = calls[0]
    print(f"\n=== 调用者 {c:#x} 附近 ===")
    start = max(c - 0x30, 0x1000)
    for insn in md.disasm(bytes(img[start:c+0x40]), imgbase + start):
        line = f"  {insn.address-imgbase:#x}: {insn.mnemonic:9s} {insn.op_str}"
        if insn.mnemonic == 'call':
            for op in insn.operands:
                if op.type == capstone.x86.X86_OP_IMM and op.imm == TARGET:
                    line += "   <== MachineGuid读取"
        print(line)
