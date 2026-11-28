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
JCC = ('je','jne','jz','jnz','jae','jb','ja','jbe','jg','jl','jge','jle')
def dump(lo, hi):
    for insn in md.disasm(bytes(img[lo:hi]), imgbase + lo):
        rva = insn.address - imgbase
        mark = ''
        if insn.mnemonic in ('cmp', 'test'):
            mark = '  <<检测'
        if insn.mnemonic in JCC:
            dst = 0
            if insn.operands and insn.operands[0].type == capstone.x86.X86_OP_IMM:
                dst = insn.operands[0].imm - imgbase
            mark += f'  <<<起跳->{dst:#x}'
        print(f'  {rva:#x}: {insn.mnemonic:8s} {insn.op_str}{mark}')
dump(0x5d3220, 0x5d3690)
