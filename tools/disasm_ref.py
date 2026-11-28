"""Disassemble reference proxy DLL Ordinal1 + list sections/imports."""
import pefile, capstone, sys

PATH = r"E:\CK-1.58.3\miniworldLauncher\minigameappbase.dll"
pe = pefile.PE(PATH)
print("=== SECTIONS ===")
for s in pe.sections:
    print(f"  {s.Name.rstrip(bytes([0])).decode(errors='replace'):8s} VA={pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress:#x} VS={s.Misc_VirtualSize:#x} RS={s.SizeOfRawData:#x} Ent={s.get_entropy():.2f}")
print("=== IMPORTS ===")
try:
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        print(f"  {entry.dll.decode(errors='replace')}")
        for imp in entry.imports[:40]:
            print(f"    {hex(imp.address)} {imp.name.decode(errors='replace') if imp.name else 'ord'+str(imp.ordinal)}")
        if len(entry.imports) > 40:
            print(f"    ... ({len(entry.imports)} total)")
except Exception as e:
    print("  no imports:", e)
print("=== STRINGS (ascii+wide) ===")
import re
data = open(PATH, 'rb').read()
for m in re.finditer(rb"[\x20-\x7e]{5,}", data):
    print("  A:", m.group().decode())
for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data):
    print("  W:", m.group().decode('utf-16le', errors='replace'))