"""统计 libiworld 里所有 RegQueryValueExW 调用点，看 MachineGuid 是否只有一个读取点。"""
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

# 找 RegQueryValueExW 的 IAT 地址
iat = None
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    if entry.dll.lower().startswith(b'advapi32'):
        for imp in entry.imports:
            if imp.name and imp.name == b'RegQueryValueExW':
                iat = imp.address
print(f"RegQueryValueExW IAT @ {iat:#x}")

# 扫描所有 call [rip+disp] 指向 IAT 的位置
text = pe.sections[0]
calls = []
for insn in md.disasm(bytes(img[text.VirtualAddress:text.VirtualAddress+text.Misc_VirtualSize]), imgbase + text.VirtualAddress):
    if insn.mnemonic == 'call' and len(insn.operands) > 0:
        op = insn.operands[0]
        if op.type == capstone.x86.X86_OP_MEM:
            eff = None
            if op.mem.base == capstone.x86.X86_REG_RIP:
                eff = insn.address + insn.size + op.mem.disp
            if eff == iat:
                calls.append(insn.address - imgbase)

print(f"\nlibiworld 里所有 call RegQueryValueExW 的位置（共 {len(calls)} 处）:")
for c in calls:
    print(f"  {c:#x}")
