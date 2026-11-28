"""定位「读本机 HWID 判断检测」的起跳地址（条件跳转指令）。
链路：0x5d37d1 -> 0x5d3010(上报封装) -> 0x5d303c -> 0x5d3fa0(采集函数)。
反汇编两段，标注所有 cmp/test 后的条件跳转。"""
import pefile, capstone, struct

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

JCC = ('je','jne','jz','jnz','jae','jb','ja','jbe','jg','jl','jge','jle','js','jns','jo','jno')

def dump(lo, hi, title):
    print(f"\n===== {title} [{lo:#x}..{hi:#x}] =====")
    prev_test = False
    for insn in md.disasm(bytes(img[lo:hi]), imgbase + lo):
        rva = insn.address - imgbase
        mark = ''
        if insn.mnemonic == 'call':
            # 计算 rel32 目标
            if insn.operands and insn.operands[0].type == capstone.x86.X86_OP_IMM:
                dst = insn.operands[0].imm
                if dst == imgbase + 0x5d3fa0:
                    mark = '  <== call HWID采集 0x5d3fa0'
                elif dst == imgbase + 0x5d3010:
                    mark = '  <== call 上报封装 0x5d3010'
        if insn.mnemonic in ('cmp','test'):
            prev_test = True
            mark += '  <<<< 比较/检测'
        if insn.mnemonic in JCC:
            dst = insn.operands[0].imm - imgbase if insn.operands and insn.operands[0].type == capstone.x86.X86_OP_IMM else 0
            mark += f'  <<<< 起跳 -> {dst:#x}'
        print(f"  {rva:#x}: {insn.mnemonic:8s} {insn.op_str}{mark}")

# 上报封装 0x5d3010 完整函数
dump(0x5d3010, 0x5d3220, "上报封装 0x5d3010 (读HWID+上报)")

# 调用者 0x5d37d1 所在函数
dump(0x5d3700, 0x5d3920, "调用者 0x5d37d1 所在函数")
