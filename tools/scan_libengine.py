"""在 libEngine.dll 里搜索 MachineGuid 字符串引用 + 相关校验。"""
import pefile

PATH = r"E:\miniworldLauncher\libEngine.dll"
pe = pefile.PE(PATH)
data = open(PATH, 'rb').read()
print(f"libEngine.dll: {len(data)} B, imagebase {pe.OPTIONAL_HEADER.ImageBase:#x}")

# 找 MachineGuid 宽字符串
needle = "MachineGuid".encode('utf-16le')
positions = []
start = 0
while True:
    idx = data.find(needle, start)
    if idx < 0: break
    positions.append(idx)
    start = idx + 1

print(f"\nMachineGuid 宽字符串出现 {len(positions)} 次:")
for idx in positions:
    rva = None
    for s in pe.sections:
        if s.PointerToRawData <= idx < s.PointerToRawData + s.SizeOfRawData:
            rva = s.VirtualAddress + (idx - s.PointerToRawData)
            break
    print(f"  文件偏移 {idx} -> RVA {rva:#x}")

# 找 RegQueryValueExW 字符串（窄）
needle2 = b"RegQueryValueExW"
idx2 = data.find(needle2)
print(f"\nRegQueryValueExW 窄字符串 @ 文件偏移 {idx2}")

# 找 MachineGuid 附近的 .data 段
print("\n=== libEngine 段 ===")
for s in pe.sections:
    print(f"  {s.Name.rstrip(bytes([0])).decode(errors='replace'):10s} VA={s.VirtualAddress:#x} VS={s.Misc_VirtualSize:#x} RS={s.SizeOfRawData:#x} Ent={s.get_entropy():.2f}")
