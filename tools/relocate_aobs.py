"""针对当前 E:\miniworldLauncher\libiworld.dll 重新定位全部特征码。
用 bytes.find 高效扫描（避免逐字节双重循环）。"""
import pefile, time, sys

PATH = r"E:\miniworldLauncher\libiworld.dll"
pe = pefile.PE(PATH)
imgbase = pe.OPTIONAL_HEADER.ImageBase
data = open(PATH, 'rb').read()
print(f"libiworld.dll: {len(data)} B, imagebase {imgbase:#x}, SizeOfImage {pe.OPTIONAL_HEADER.SizeOfImage:#x}")
print("=== 段 ===")
for s in pe.sections:
    print(f"  {s.Name.rstrip(bytes([0])).decode(errors='replace'):10s} VA={s.VirtualAddress:#x} VS={s.Misc_VirtualSize:#x} RS={s.SizeOfRawData:#x} Ent={s.get_entropy():.2f}")

def parse(pat):
    b = []; m = []
    for t in pat.split():
        if t == '??': b.append(0); m.append(0)
        else: b.append(int(t,16)); m.append(1)
    return bytes(b), m

def find_all(blob, pat_bytes, mask, base_va, maxhits=20):
    """用确定性前缀定位 + 掩码验证，返回 RVA 列表。"""
    hits = []
    # 找到第一个确定字节作为锚，用 find 快速推进
    plen = len(pat_bytes)
    # 用第一个非 ?? 字节作为首锚
    first_det = next((i for i,m in enumerate(mask) if m), None)
    if first_det is None:
        return hits
    anchor = pat_bytes[first_det:first_det+1]
    start = 0
    while True:
        idx = blob.find(anchor, start)
        if idx < 0: break
        if idx >= first_det:
            cand_start = idx - first_det
            if cand_start + plen <= len(blob):
                ok = True
                for j in range(plen):
                    if mask[j] and blob[cand_start+j] != pat_bytes[j]:
                        ok = False; break
                if ok:
                    hits.append(base_va + cand_start)
                    if len(hits) >= maxhits: break
        start = idx + 1
    return hits

def scan(pat, maxhits=20):
    pb, mask = parse(pat)
    allhits = []
    for s in pe.sections:
        if s.Misc_VirtualSize == 0: continue
        blob = data[s.PointerToRawData : s.PointerToRawData + s.SizeOfRawData]
        allhits.extend(find_all(blob, pb, mask, s.VirtualAddress, maxhits - len(allhits)))
        if len(allhits) >= maxhits: break
    return allhits

tests = [
    # 引擎入口：参考副本短锚点（匹配-0x25=入口）
    ("引擎入口短锚(参考)", "49 8B F0 48 8B EA E8 ?? ?? ?? ?? 48 8B D8 48 85 C0"),
    # 引擎入口完整 prologue（前任 kOrd1Aob，注释 RVA 0x819d60）
    ("引擎入口prologue(kOrd1Aob)", "48 89 5C 24 ?? 48 89 6C 24 ?? 48 89 74 24 ?? 48 89 7C 24 ?? 41 56 48 83 EC 30 4C 8B F1 41 8B F9 B9 D0 00 00 00 49 8B F0 48 8B EA E8"),
    # 四类 bypass
    ("弹窗(MessageBox uType)", "41 B9 ?? ?? ?? ?? 4C 8D 05 ?? ?? ?? ?? 48 8D 15 ?? ?? ?? ?? 33"),
    ("过检测gate(jne)", "40 53 48 83 EC 30 48 8B D9 E8 ?? ?? ?? ?? 84 C0 75 21"),
    ("过ACE flag(je)", "48 8B F9 0F B6 05 ?? ?? ?? ?? 90 84 C0 0F 84 ?? ?? ?? ??"),
    ("过ACE load(LoadLibraryW)", "48 8D 4C 24 20 FF 15 ?? ?? ?? ?? 48 89 05 ?? ?? ?? ?? 48 85 C0"),
    ("HWID(RegQueryValueExW)", "45 33 C0 48 8B 4C 24 30 FF 15 ?? ?? ?? ?? 85 C0 0F 85 ?? ?? ?? ?? 83 7C 24 40 01"),
]

t0 = time.time()
for name, pat in tests:
    hits = scan(pat)
    print(f"\n{name}: {len(hits)} hit(s)")
    for h in hits:
        print(f"    RVA {h:#x}")
print(f"\n耗时 {time.time()-t0:.1f}s")