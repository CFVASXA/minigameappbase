"""Resolve .rdata strings at specific RVAs + dump key functions."""
import pefile, capstone

PATH = r"E:\CK-1.58.3\miniworldLauncher\minigameappbase.dll"
pe = pefile.PE(PATH)
imgbase = pe.OPTIONAL_HEADER.ImageBase

def rva2off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

data = open(PATH, 'rb').read()

def read_cstr(rva):
    off = rva2off(rva)
    if off is None: return f"<bad rva {rva:#x}>"
    end = data.index(b"\x00", off)
    s = data[off:end]
    try: return s.decode('ascii')
    except: return s.hex() + " (non-ascii)"

print("IMAGEBASE", hex(imgbase))
for rva in (0x5360, 0x5370, 0x5379, 0x53B8, 0x53BE):
    print(f"  str@{rva:#x} = {read_cstr(rva)!r}")

# scan neighbors: dump all strings in .rdata region 0x5300-0x5500
print("--- .rdata 0x5300..0x5500 ---")
off = rva2off(0x5300)
blob = data[off:off+0x200]
i = 0
while i < len(blob):
    end = blob.find(b"\x00", i)
    if end < 0: break
    if end > i:
        try:
            s = blob[i:end].decode('ascii')
            if len(s) >= 3:
                print(f"  {0x5300+i:#x}: {s!r}")
        except: pass
    i = end + 1

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
img = bytearray(pe.OPTIONAL_HEADER.SizeOfImage)
img[:len(data)] = data[:min(len(data), len(img))]
for s in pe.sections:
    off = s.PointerToRawData; va = s.VirtualAddress
    sz = min(s.SizeOfRawData, s.Misc_VirtualSize or s.SizeOfRawData)
    img[va:va+sz] = data[off:off+sz]

def dump(rva, length):
    print(f"\n--- disasm {rva:#x} len {length:#x} ---")
    for insn in md.disasm(bytes(img[rva:rva+length]), imgbase + rva):
        print(f"  {insn.address-imgbase:#x}: {insn.mnemonic:9s} {insn.op_str}")

dump(0x19a0, 0x600)   # the scan function used by Ordinal1