import pefile
pe = pefile.PE(r"E:\miniworldLauncher\libiworld.dll")
data = open(r"E:\miniworldLauncher\libiworld.dll", "rb").read()
def rva2off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None
def hexb(rva, n):
    off = rva2off(rva)
    return " ".join(f"{b:02X}" for b in data[off:off+n])

print("== 0x5d3032 读HWID调用点 (movsxd/mov/lea/call) ==")
print(hexb(0x5d3032, 22))
print("== 0x5d31e6 比较调用点 (YXJzy7ZN) ==")
print(hexb(0x5d31d3, 20))
print("== 0x5d32ce test dil,dil + jne 起跳1 ==")
print(hexb(0x5d32ce, 12))
print("== 0x5d32e7 mov rcx,rbx + call + test + je 起跳2 ==")
print(hexb(0x5d32e7, 16))
print("== 0x5d338b 重写deviceidd调用点 ==")
print(hexb(0x5d3381, 16))
