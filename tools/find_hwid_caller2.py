"""定位 HWID 采集函数 0x5d3fa0 的返回值类型与直接/间接调用点。"""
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

print("=== 函数真正结尾 0x5d4cb4..0x5d4cd5 (返回 rax 来源) ===")
for insn in md.disasm(bytes(img[0x5d4cb4:0x5d4cd5]), imgbase + 0x5d4cb4):
    print(f"  {insn.address-imgbase:#x}: {insn.mnemonic:9s} {insn.op_str}")

# 往前找 rax 的赋值（函数返回值）
print("\n=== 返回前 rax 赋值点 (0x5d4c80..0x5d4cb4) ===")
for insn in md.disasm(bytes(img[0x5d4c80:0x5d4cb4]), imgbase + 0x5d4c80):
    print(f"  {insn.address-imgbase:#x}: {insn.mnemonic:9s} {insn.op_str}")

# 全镜像扫描 call rel32 到 0x5d3fa0
base_va = imgbase + 0x5d3fa0
callers = []
for s in pe.sections:
    if not (s.Characteristics & 0x20000000):
        continue
    va = s.VirtualAddress; sz = s.Misc_VirtualSize
    blob = img[va:va+sz]
    off = 0
    while off < len(blob) - 5:
        if blob[off] == 0xE8:
            rel = struct.unpack('<i', bytes(blob[off+1:off+5]))[0]
            dst = imgbase + va + off + 5 + rel
            if dst == base_va:
                callers.append(imgbase + va + off)
        off += 1
print(f"\n=== 直接 call 0x5d3fa0 的调用点 ({len(callers)} 处) ===")
for c in callers:
    print(f"  {c-imgbase:#x}")

# 搜 .data/.rdata 里存了 0x5d3fa0 的 qword（vtable/函数指针）
val = struct.pack('<Q', base_va)
print("\n=== 存有 0x5d3fa0 指针的数据槽位 ===")
for s in pe.sections:
    if not (s.Characteristics & 0xC0000000):  # readable + writable or readable
        continue
    blob = img[s.VirtualAddress : s.VirtualAddress + s.Misc_VirtualSize]
    idx = 0; cnt = 0
    while cnt < 30:
        idx = blob.find(val, idx)
        if idx < 0:
            break
        rva = s.VirtualAddress + idx
        print(f"  .{s.Name.decode().strip()!r} RVA {rva:#x}")
        idx += 1; cnt += 1
    if cnt == 0:
        print(f"  .{s.Name.decode().strip()!r}: 无")
