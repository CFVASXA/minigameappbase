import pefile, capstone, struct
p = r"D:\miniworldLauncher\MicroMiniNew.exe"
pe = pefile.PE(p)
data = open(p, 'rb').read()
imgbase = pe.OPTIONAL_HEADER.ImageBase

img = bytearray(pe.OPTIONAL_HEADER.SizeOfImage)
img[:len(data)] = data[:min(len(data), len(img))]
for s in pe.sections:
    off = s.PointerToRawData; va = s.VirtualAddress
    sz = min(s.SizeOfRawData, s.Misc_VirtualSize or s.SizeOfRawData)
    img[va:va+sz] = data[off:off+sz]

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True

# 找 ShellExecuteW / ShellExecuteExW 的 IAT 槽
iat = {}
if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        for i in d.imports:
            if i.name and b'ShellExecute' in i.name:
                iat[i.address] = i.name.decode()

# 找 FF 15 (call [IAT]) 到这些槽的调用点
def find_calls_to_iats():
    result = []
    for s in pe.sections:
        if not (s.Characteristics & 0x20000000):
            continue
        blob = img[s.VirtualAddress : s.VirtualAddress + s.Misc_VirtualSize]
        for off in range(len(blob) - 6):
            if blob[off] == 0xFF and blob[off+1] == 0x15:
                disp = struct.unpack('<i', bytes(blob[off+2:off+6]))[0]
                iat_addr = (imgbase + s.VirtualAddress + off + 6 + disp) & 0xFFFFFFFF
                rva = iat_addr - imgbase
                if rva in iat:
                    result.append((imgbase + s.VirtualAddress + off, iat[rva]))
    return result

calls = find_calls_to_iats()
print(f"ShellExecute 调用点: {len(calls)} 处")
for va, name in calls:
    print(f"  {va-imgbase:#x} -> {name}")
    # 反汇编调用点前 40 字节，看参数构造
    start = va - imgbase - 50
    if start < 0: start = 0
    print(f"  --- 反汇编 {start:#x}..{va-imgbase:#x} ---")
    for insn in md.disasm(bytes(img[start:va-imgbase+6]), imgbase + start):
        if insn.address >= va:
            print(f"    {insn.address-imgbase:#x}: {insn.mnemonic:8s} {insn.op_str}  <== call")
            break
        print(f"    {insn.address-imgbase:#x}: {insn.mnemonic:8s} {insn.op_str}")
