// util.c —— AOB 扫描、内存补丁、指令长度解码、inline-hook
#include "common.h"

// ================= AOB =================
typedef struct { uint8_t bytes[64]; uint8_t mask[64]; size_t len; } aob_t;

static int aob_parse(const char* pat, aob_t* out) {
    size_t n = 0; const char* p = pat;
    while (*p && n < 64) {
        while (*p == ' ') ++p;
        if (!*p) break;
        if (p[0] == '?' && p[1] == '?') { out->bytes[n]=0; out->mask[n]=0; }
        else {
            int h = (p[0]>='0'&&p[0]<='9')?p[0]-'0':(p[0]>='a'&&p[0]<='f')?p[0]-'a'+10:(p[0]>='A'&&p[0]<='F')?p[0]-'A'+10:-1;
            int l = (p[1]>='0'&&p[1]<='9')?p[1]-'0':(p[1]>='a'&&p[1]<='f')?p[1]-'a'+10:(p[1]>='A'&&p[1]<='F')?p[1]-'A'+10:-1;
            if (h<0||l<0) return 0;
            out->bytes[n]=(uint8_t)((h<<4)|l); out->mask[n]=1;
        }
        ++n; p+=2;
    }
    out->len=n; return n>0;
}

size_t aob_scan(const uint8_t* base, size_t size, const char* pat,
                size_t* hits, size_t maxhits) {
    aob_t a; if (!aob_parse(pat,&a)) return 0;
    size_t count=0;
    for (size_t i=0; i+a.len<=size; ++i) {
        int ok=1;
        for (size_t j=0; j<a.len; ++j) if (a.mask[j]&&base[i+j]!=a.bytes[j]) { ok=0; break; }
        if (ok) { if (count<maxhits) hits[count]=i; ++count; }
    }
    return count;
}

int mem_patch(uint8_t* addr, const uint8_t* patch, size_t len) {
    DWORD old;
    if (!VirtualProtect(addr,len,PAGE_EXECUTE_READWRITE,&old)) return 0;
    memcpy(addr,patch,len);
    VirtualProtect(addr,len,old,&old);
    FlushInstructionCache(GetCurrentProcess(),addr,len);
    return 1;
}

// ================= x64 指令长度解码 =================
// 从 p[mi] 开始计算 ModRM 寻址的总长度（含 modrm 字节 + SIB + disp）
static int modrm_len_at(const uint8_t* p, int mi) {
    uint8_t modrm = p[mi];
    int mod = modrm >> 6, rm = modrm & 7;
    int len = 1;   // modrm
    if (mod == 3) return len;
    if (rm == 4) {                            // SIB
        uint8_t sib = p[mi + 1];
        int base = sib & 7;
        len += 1;
        if (mod == 0 && base == 5) len += 4;  // SIB + disp32（无 base）
        else if (mod == 1) len += 1;          // SIB + disp8
        else if (mod == 2) len += 4;          // SIB + disp32
    } else {
        if (rm == 5 && mod == 0) len += 4;    // disp32（RIP 相对）
        else if (mod == 1) len += 1;          // disp8
        else if (mod == 2) len += 4;          // disp32
    }
    return len;
}

static size_t lde_len(const uint8_t* p) {
    int pre = 0;
    int rex_w = 0;
    while (p[pre] == 0x64 || p[pre] == 0x65 || p[pre] == 0x66 || p[pre] == 0x67 ||
           p[pre] == 0x2E || p[pre] == 0x3E || p[pre] == 0x26 || p[pre] == 0x36 ||
           p[pre] == 0xF0 || p[pre] == 0xF2 || p[pre] == 0xF3) pre++;
    if ((p[pre] & 0xF0) == 0x40) { if (p[pre] & 0x08) rex_w = 1; pre++; }
    uint8_t op = p[pre];
    // 0F 两字节 opcode
    if (op == 0x0F) {
        uint8_t op2 = p[pre + 1];
        if (op2 == 0x05) return pre + 2;                              // syscall
        if (op2 == 0x1F) return pre + 2 + modrm_len_at(p, pre + 2);   // nop r/m
        if (op2 >= 0x80 && op2 <= 0x8F) return pre + 6;               // jcc rel32
        // movzx/movsx/cmovcc/setcc/imul/cmpxchg（0F xx /r 带 ModRM）
        if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF ||
            (op2 >= 0x40 && op2 <= 0x4F) || (op2 >= 0x90 && op2 <= 0x9F) ||
            op2 == 0xAF || op2 == 0xB0 || op2 == 0xB1 || op2 == 0xB3 ||
            op2 == 0xA0 || op2 == 0xA1)
            return pre + 2 + modrm_len_at(p, pre + 2);
        // shld/shrd（0F A4/A5/AC/AD /r ib）
        if (op2 == 0xA4 || op2 == 0xA5 || op2 == 0xAC || op2 == 0xAD)
            return pre + 2 + modrm_len_at(p, pre + 2) + 1;
        return 0;
    }
    // 单字节 opcode + ModRM
    if (op == 0x89 || op == 0x8B || op == 0x8D || op == 0x88 || op == 0x8A ||
        op == 0x01 || op == 0x03 || op == 0x29 || op == 0x2B ||
        op == 0x31 || op == 0x33 || op == 0x39 || op == 0x3B || op == 0x85 ||
        op == 0x63 || op == 0xFF || op == 0xD3)
        return pre + 1 + modrm_len_at(p, pre + 1);
    // imul（69 imm32 / 6B imm8）
    if (op == 0x69) return pre + 1 + modrm_len_at(p, pre + 1) + 4;
    if (op == 0x6B) return pre + 1 + modrm_len_at(p, pre + 1) + 1;
    // group1 imm8 / imm32
    if (op == 0x83) return pre + 1 + modrm_len_at(p, pre + 1) + 1;
    if (op == 0x81) return pre + 1 + modrm_len_at(p, pre + 1) + 4;
    // group3
    if (op == 0xF6) return pre + 1 + modrm_len_at(p, pre + 1) + 1;
    if (op == 0xF7) return pre + 1 + modrm_len_at(p, pre + 1) + 4;
    // mov r/m, imm
    if (op == 0xC7) return pre + 1 + modrm_len_at(p, pre + 1) + 4;
    if (op == 0xC6) return pre + 1 + modrm_len_at(p, pre + 1) + 1;
    // group2 shift（C1/D1 imm8）
    if (op == 0xC1 || op == 0xD1) return pre + 1 + modrm_len_at(p, pre + 1) + 1;
    if (op >= 0x50 && op <= 0x5F) return pre + 1;                     // push/pop r
    if ((op >= 0x70 && op <= 0x7F) || op == 0xEB) return pre + 2;     // jcc rel8
    if (op >= 0xB8 && op <= 0xBF) return pre + (rex_w ? 9 : 5);       // mov r, imm
    if (op == 0xE8 || op == 0xE9) return pre + 5;                     // call/jmp rel32
    if (op == 0xC3 || op == 0x90 || op == 0xCC) return pre + 1;       // ret/nop/int3
    if (op == 0xCD) return pre + 2;                                   // int imm8
    return 0;
}

size_t lde_boundary(const uint8_t* p, size_t min_len) {
    size_t total = 0;
    while (total < min_len) {
        size_t l = lde_len(p + total);
        if (l == 0) return 0;
        total += l;
    }
    return total;
}

// ================= 通用 inline-hook =================
// 用 VirtualAlloc 分配可执行 trampoline（避免 .data 段执行被 DEP/CFG 拦截）
int inline_hook(void* target_fn, void* detour_fn, void** tramp_out) {
    uint8_t* t = (uint8_t*)target_fn;
    size_t n = lde_boundary(t, 14);
    if (n == 0 || n > 32) {
        // 诊断：dump 目标函数前 16 字节，定位 LDE 卡点（如被 ACE hotpatch）
        char hex[16 * 3 + 1]; int off = 0;
        for (int i = 0; i < 16; i++) off += sprintf_s(hex + off, sizeof(hex) - off, "%02X ", t[i]);
        mlogf("inline_hook: LDE 失败 @%p 开头 [%s]", target_fn, hex);
        return 0;
    }

    // 分配可执行 trampoline：原字节 + jmp [rip+0] 回原函数
    uint8_t* tramp = (uint8_t*)VirtualAlloc(NULL, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!tramp) return 0;
    memcpy(tramp, t, n);
    uint8_t* p = tramp + n;
    *p++ = 0xFF; *p++ = 0x25; *p++ = 0; *p++ = 0; *p++ = 0; *p++ = 0;
    *(uint64_t*)p = (uint64_t)(intptr_t)(t + n);
    FlushInstructionCache(GetCurrentProcess(), tramp, n + 14);

    // 跳板：目标函数开头 -> detour
    uint8_t jb[14]; jb[0] = 0xFF; jb[1] = 0x25; jb[2] = 0; jb[3] = 0; jb[4] = 0; jb[5] = 0;
    *(uint64_t*)(jb + 6) = (uint64_t)(intptr_t)detour_fn;
    mem_patch(t, jb, 14);
    if (n > 14) { uint8_t np[18]; memset(np, 0x90, sizeof np); mem_patch(t + 14, np, n - 14); }

    *tramp_out = tramp;
    return 1;
}
