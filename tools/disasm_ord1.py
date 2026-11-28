"""Full disasm of reference proxy: Ordinal1 and call targets. Output to file."""
import pefile, capstone

PATH = r"E:\CK-1.58.3\miniworldLauncher\minigameappbase.dll"
OUT = r"E:\C++\minigameappbase\ref_ord1.asm"
pe = pefile.PE(PATH)
imgbase = pe.OPTIONAL_HEADER.ImageBase

def rva2off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

data = open(PATH, 'rb').read()

# build image bytes (headers + sections mapped)
img = bytearray(pe.OPTIONAL_HEADER.SizeOfImage)
import struct
img[:len(data)] = data[:min(len(data), len(img))]
for s in pe.sections:
    off = s.PointerToRawData
    va = s.VirtualAddress
    sz = min(s.SizeOfRawData, s.Misc_VirtualSize or s.SizeOfRawData)
    img[va:va+sz] = data[off:off+sz]

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

def disasm_range(start_rva, length, out):
    out.append(f"\n; ---- region RVA {start_rva:#x} .. {start_rva+length:#x} ----")
    code = bytes(img[start_rva:start_rva+length])
    for insn in md.disasm(code, imgbase + start_rva):
        out.append(f"  {insn.address-imgbase:#x}: {insn.mnemonic:9s} {insn.op_str}")

# Ordinal1 RVA 0x11C0, .text size 0x3c18 -> dump to 0x3200 to cover CRT too
with open(OUT, "w", encoding="utf-8") as f:
    pass
out = []
disasm_range(0x11C0, 0x3200, out)
open(OUT, "w", encoding="utf-8").write("\n".join(out))
print("written", OUT, len(out), "lines")