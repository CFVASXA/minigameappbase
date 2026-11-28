"""Analyze current game dir minigameapp.exe packing state + compare versions."""
import pefile, hashlib

for path in (r"E:\miniworldLauncher\minigameapp.exe",
             r"E:\CK-1.58.3\miniworldLauncher\minigameapp.exe",
             r"E:\miniworldLauncher\minigameapppc.exe",
             r"E:\miniworldLauncher\iworldpc.exe"):
    print("="*70)
    print(path)
    d = open(path, 'rb').read()
    print("  size", len(d), "md5", hashlib.md5(d).hexdigest()[:12])
    try:
        pe = pefile.PE(path)
        print("  EP", hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint), "imgbase", hex(pe.OPTIONAL_HEADER.ImageBase))
        for s in pe.sections:
            print(f"    {s.Name.rstrip(bytes([0])).decode(errors='replace'):10s} VA={s.VirtualAddress:#x} VS={s.Misc_VirtualSize:#x} RS={s.SizeOfRawData:#x} Ent={s.get_entropy():.2f}")
        print("  --- imports ---")
        try:
            for e in pe.DIRECTORY_ENTRY_IMPORT:
                names = [i.name.decode(errors='replace') if i.name else f"ord{i.ordinal}" for i in e.imports]
                print(f"    {e.dll.decode(errors='replace')}: {names}")
        except Exception as ex:
            print("    none:", ex)
    except Exception as ex:
        print("  PE error:", ex)