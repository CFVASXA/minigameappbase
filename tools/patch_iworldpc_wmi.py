"""磁盘补丁 iworldpc.exe：破坏 WMI 属性名（同长度），让序列号/MAC/ProcessorId 退化为空。
策略：只破坏属性名（不破坏类名），WMI 查询仍成功，但目标属性返回空 → device_id 退化。
"""
import shutil, hashlib

SRC = r"D:\miniworldLauncher\iworldpc.exe"
DST = r"D:\miniworldLauncher\iworldpc.exe.patched"

data = bytearray(open(SRC, 'rb').read())

def patch(off, old: bytes, new: bytes):
    assert len(old) == len(new), f"长度不一致 {old} vs {new}"
    if data[off:off+len(old)] == old:
        data[off:off+len(old)] = new
        return True
    return False

# WMI 属性名破坏（同长度，首字符/关键字符改成不存在的属性）
edits = [
    # (偏移, 原字符串, 新字符串, 说明)
    (0x492e5, b'SerialNumber', b'SerialXumber', 'Win32_DiskDrive.SerialNumber'),
    (0x4936d, b'SerialNumber', b'SerialXumber', 'Win32_BaseBoard.SerialNumber'),
    (0x49400, b'SerialNumber', b'SerialXumber', 'Win32_BIOS.SerialNumber'),
    (0x4926a, b'MACAddress',  b'MACAddresX',  'Win32_NetworkAdapter.MACAddress'),
    (0x493ad, b'ProcessorId', b'ProcessorXP', 'Win32_Processor.ProcessorId'),
]

ok = 0
for off, old, new, desc in edits:
    if patch(off, old, new):
        print(f"[OK] {off:#x} {old.decode()} -> {new.decode()}  ({desc})")
        ok += 1
    else:
        print(f"[FAIL] {off:#x} 字节不匹配: {data[off:off+len(old)]}")

open(DST, 'wb').write(data)
print(f"\n写入 {DST}")
print(f"SHA-256: {hashlib.sha256(data).hexdigest()}")
print(f"成功 {ok}/{len(edits)} 处")
