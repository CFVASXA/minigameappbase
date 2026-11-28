"""验证 0x5d303c 调用点 AOB 唯一性，并读取调用指令 rel32 确认目标。"""
import pefile, struct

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

def aob_find(blob, pat):
    import re
    # pat: "48 8B F9 ?? ..."
    toks = pat.split()
    regex = b''
    for t in toks:
        if '?' in t:
            regex += b'.'
        else:
            regex += bytes([int(t, 16)])
    hits = []
    off = 0
    while True:
        i = blob.find(regex, off)
        if i < 0: break
        hits.append(i)
        off = i + 1
    return hits

# 调用点 AOB：mov rdi,rcx; lea rcx,[rbp+18]; call rel32; nop; lea rdx,[rbp+18]; cmp [rbp+30],10
pat = "48 8B F9 48 8D 4D 18 E8 ?? ?? ?? ?? 90 48 8D 55 18 48 83 7D 30 10"
for s in pe.sections:
    if not (s.Characteristics & 0x20000000):
        continue
    blob = img[s.VirtualAddress : s.VirtualAddress + s.Misc_VirtualSize]
    hits = aob_find(bytes(blob), pat)
    for h in hits:
        va = s.VirtualAddress + h
        # call 在 +4
        call_off = va + 4
        rel = struct.unpack('<i', bytes(img[call_off+1:call_off+5]))[0]
        dst = imgbase + call_off + 5 + rel
        print(f"AOB 命中 RVA {va:#x}, call@ {call_off:#x} -> 目标 {dst-imgbase:#x}")

# 直接确认 0x5d303c 处 call 的目标
rel = struct.unpack('<i', bytes(img[0x5d303c+1:0x5d303c+5]))[0]
dst = imgbase + 0x5d303c + 5 + rel
print(f"0x5d303c call -> {dst-imgbase:#x} (应为 0x5d3fa0)")
