"""Fast AOB verify against current libiworld.dll (scan .text only)."""
import pefile, time

PATH = r"E:\miniworldLauncher\libiworld.dll"
pe = pefile.PE(PATH)
data = open(PATH, 'rb').read()

def parse(pat):
    b = []; m = []
    for t in pat.split():
        if t == '??': b.append(0); m.append(0)
        else: b.append(int(t,16)); m.append(1)
    return b, m

def scan_in_section(section, pat, maxhits=5):
    b, m = parse(pat)
    blob = data[section.PointerToRawData : section.PointerToRawData + section.SizeOfRawData]
    base = section.VirtualAddress
    hits = []
    for i in range(len(blob) - len(b)):
        ok = True
        for j in range(len(b)):
            if m[j] and blob[i+j] != b[j]: ok = False; break
        if ok:
            hits.append(base + i)
            if len(hits) >= maxhits: break
    return hits

tests = {
    "engine entry kOrd1Aob": "48 89 5C 24 ?? 48 89 6C 24 ?? 48 89 74 24 ?? 48 89 7C 24 ?? 41 56 48 83 EC 30 4C 8B F1 41 8B F9 B9 D0 00 00 00 49 8B F0 48 8B EA E8",
    "ref short (popup)": "41 B9 ?? ?? ?? ?? 4C 8D 05 ?? ?? ?? ?? 48 8D 15 ?? ?? ?? ?? 33",
    "gate bypass": "40 53 48 83 EC 30 48 8B D9 E8 ?? ?? ?? ?? 84 C0 75 21",
    "ace flag gate": "48 8B F9 0F B6 05 ?? ?? ?? ?? 90 84 C0 0F 84 ?? ?? ?? ??",
    "ace load block": "48 8D 4C 24 20 FF 15 ?? ?? ?? ?? 48 89 05 ?? ?? ?? ?? 48 85 C0",
    "hwid": "45 33 C0 48 8B 4C 24 30 FF 15 ?? ?? ?? ?? 85 C0 0F 85 ?? ?? ?? ?? 83 7C 24 40 01",
}
t0 = time.time()
for name, pat in tests.items():
    allhits = []
    for s in pe.sections:
        if s.Misc_VirtualSize == 0: continue
        allhits.extend(scan_in_section(s, pat))
    print(f"{name}: {len(allhits)} hit(s) -> {[hex(h) for h in allhits]}")
print(f"done in {time.time()-t0:.1f}s")