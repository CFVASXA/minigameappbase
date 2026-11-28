"""完整反汇编 过ACE/minigameappbase.dll 的 Ordinal1(RVA 0x1330)。"""
import pefile, capstone

PATH = r"E:\CK-1.58.3\过ACE\minigameappbase.dll"
OUT = r"E:\C++\minigameappbase\ace_ord1.asm"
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

# .text 段范围
text = None
for s in pe.sections:
    if s.Name.startswith(b'.text'):
        text = s; break
text_start = text.VirtualAddress
text_size = text.Misc_VirtualSize

out = []
for insn in md.disasm(bytes(img[text_start:text_start+text_size]), imgbase + text_start):
    line = f"  {insn.address-imgbase:#x}: {insn.mnemonic:9s} {insn.op_str}"
    # 解析 rip-relative 目标（字符串/调用）
    for op in insn.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            tgt = insn.address + insn.size + op.mem.disp
            # 尝试读字符串
            rva = tgt - imgbase
            try:
                # 宽字符串
                off = None
                for s2 in pe.sections:
                    if s2.VirtualAddress <= rva < s2.VirtualAddress + s2.SizeOfRawData:
                        off = s2.PointerToRawData + (rva - s2.VirtualAddress); break
                if off:
                    end = data.find(b'\x00\x00', off)
                    if end > off and end - off < 80:
                        s = data[off:end].decode('utf-16le', errors='replace')
                        if s and all(32 <= ord(c) < 127 for c in s):
                            line += f"   ; \"{s}\""
            except: pass
    out.append(line)

open(OUT, 'w', encoding='utf-8').write('\n'.join(out))
print(f"written {OUT}, {len(out)} lines")

# 也提取窄字符串引用
print("\n=== Ordinal1 入口 0x1330 前 80 行 ===")
for line in out[:80]:
    print(line)
