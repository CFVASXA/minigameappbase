"""找到所有引用 "Security component error" 弹窗文本(0x1553730) 的代码位置。
x64 下引用方式: lea rdx/lea r8, [rip+disp32]。disp = target_rva - (insn_end_rva)。
在 .text 里扫描 disp32 匹配。"""
import pefile, capstone, struct

PATH = r"E:\miniworldLauncher\libiworld.dll"
pe = pefile.PE(PATH)
imgbase = pe.OPTIONAL_HEADER.ImageBase
data = open(PATH, 'rb').read()

# 目标字符串 RVA（之前已确认）
STR_TITLE = 0x1553710   # "Security Erro\x00"
STR_TEXT  = 0x1553730   # "Security component error..."

img = bytearray(pe.OPTIONAL_HEADER.SizeOfImage)
img[:len(data)] = data[:min(len(data), len(img))]
for s in pe.sections:
    off = s.PointerToRawData; va = s.VirtualAddress
    sz = min(s.SizeOfRawData, s.Misc_VirtualSize or s.SizeOfRawData)
    img[va:va+sz] = data[off:off+sz]

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

text = pe.sections[0]  # .text
text_start = text.VirtualAddress
text_end = text_start + text.Misc_VirtualSize

print(f".text 范围: {text_start:#x} .. {text_end:#x}")

refs = []
for insn in md.disasm(bytes(img[text_start:text_end]), imgbase + text_start):
    if insn.mnemonic == 'lea':
        # 检查 rip-relative disp32 是否指向目标字符串
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                target = insn.address + insn.size + op.mem.disp
                if target - imgbase in (STR_TITLE, STR_TEXT):
                    refs.append((insn.address - imgbase, insn.mnemonic, target - imgbase,
                                 'title' if target-imgbase==STR_TITLE else 'text'))

print(f"\n引用 'Security Error' 弹窗字符串的代码位置（共 {len(refs)} 处）:")
for rva, mn, tgt, kind in refs:
    print(f"  {rva:#x}: {mn} -> {kind} @{tgt:#x}")
