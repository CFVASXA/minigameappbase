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
static size_t lde_len(const uint8_t* p) {
    int pre = 0;
    int rex_w = 0;
    while (p[pre] == 0x64 || p[pre] == 0x65 || p[pre] == 0x66 || p[pre] == 0x67 ||
           p[pre] == 0x2E || p[pre] == 0x3E || p[pre] == 0x26 || p[pre] == 0x36 ||
           p[pre] == 0xF0 || p[pre] == 0xF2 || p[pre] == 0xF3) pre++;
    if ((p[pre] & 0xF0) == 0x40) { if (p[pre] & 0x08) rex_w = 1; pre++; }
    uint8_t op = p[pre];
    if (op == 0x0F) {
        uint8_t op2 = p[pre + 1];
        if (op2 == 0x05) return pre + 2;                     // syscall
        if (op2 == 0x1F) return pre + 3;                     // nop r/m
        if (op2 >= 0x80 && op2 <= 0x8F) return pre + 6;      // jcc rel32
        return 0;
    }
    if (op == 0x89 || op == 0x8B || op == 0x8D ||
        op == 0x01 || op == 0x03 || op == 0x29 || op == 0x2B ||
        op == 0x31 || op == 0x33 || op == 0x39 || op == 0x3B || op == 0x85) {  // mov/lea/xor/cmp/sub/test/add
        uint8_t modrm = p[pre + 1]; uint8_t mod = modrm >> 6, rm = modrm & 7;
        if (mod == 0x03) return pre + 2;
        if (rm == 0x04) {
            uint8_t sib = p[pre + 2], base = sib & 7;
            int disp = (mod == 0x01) ? 1 : (mod == 0x02) ? 4 : (base == 0x05 ? 4 : 0);
            return pre + 3 + disp;
        }
        if (rm == 0x05 && mod == 0x00) return pre + 6;
        if (mod == 0x01) return pre + 3;
        if (mod == 0x02) return pre + 7;
        return pre + 2;
    }
    if (op >= 0x50 && op <= 0x5F) return pre + 1;            // push/pop r
    if (op == 0x83) return pre + 3;
    if (op == 0x81) {
        uint8_t mod = (p[pre + 1] >> 6) & 3;
        if (mod == 0x01) return pre + 7;
        if (mod == 0x02) return pre + 11;
        return pre + 6;
    }
    if (op == 0xF6 || op == 0xF7) {
        uint8_t modrm = p[pre + 1]; uint8_t mod = modrm >> 6, rm = modrm & 7;
        int base = 2, disp = 0;
        if (mod != 0x03) {
            if (rm == 0x04) {
                uint8_t sib = p[pre + 2], sbase = sib & 7;
                disp = (mod == 0x01) ? 1 : (mod == 0x02) ? 4 : (sbase == 0x05 ? 4 : 0);
                base = 3;
            } else if (rm == 0x05 && mod == 0x00) disp = 4;
            else if (mod == 0x01) disp = 1;
            else if (mod == 0x02) disp = 4;
        }
        int imm = (op == 0xF6) ? 1 : 4;
        return pre + base + disp + imm;
    }
    if (op == 0xC7) {
        uint8_t modrm = p[pre + 1], mod = modrm >> 6, rm = modrm & 7;
        int base = 2, disp = 0;
        if (mod != 0x03) {
            if (rm == 0x04) {
                uint8_t sib = p[pre + 2], sbase = sib & 7;
                disp = (mod == 0x01) ? 1 : (mod == 0x02) ? 4 : (sbase == 0x05 ? 4 : 0);
                base = 3;
            } else if (rm == 0x05 && mod == 0x00) disp = 4;
            else if (mod == 0x01) disp = 1;
            else if (mod == 0x02) disp = 4;
        }
        return pre + base + disp + 4;
    }
    if ((op >= 0x70 && op <= 0x7F) || op == 0xEB) return pre + 2;
    if (op >= 0xB8 && op <= 0xBF) return pre + (rex_w ? 9 : 5);
    if (op == 0xE8 || op == 0xE9) return pre + 5;
    if (op == 0xC3 || op == 0x90 || op == 0xCC) return pre + 1;
    if (op == 0xCD) return pre + 2;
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
int inline_hook(void* target_fn, void* detour_fn,
                uint8_t* origbuf, size_t* origlen,
                uint8_t* trampbuf, size_t* tramplen) {
    uint8_t* t = (uint8_t*)target_fn;
    size_t n = lde_boundary(t, 14);
    if (n == 0 || n > 32) return 0;
    memcpy(origbuf, t, n);
    *origlen = n;
    uint8_t* p = trampbuf;
    memcpy(p, origbuf, n); p += n;
    *p++ = 0xFF; *p++ = 0x25; *p++ = 0; *p++ = 0; *p++ = 0; *p++ = 0;
    *(uint64_t*)p = (uint64_t)(intptr_t)(t + n); p += 8;
    *tramplen = (size_t)(p - trampbuf);
    DWORD old; VirtualProtect(trampbuf, *tramplen, PAGE_EXECUTE_READWRITE, &old);
    FlushInstructionCache(GetCurrentProcess(), trampbuf, *tramplen);
    uint8_t jb[14]; jb[0]=0xFF; jb[1]=0x25; jb[2]=0; jb[3]=0; jb[4]=0; jb[5]=0;
    *(uint64_t*)(jb+6) = (uint64_t)(intptr_t)detour_fn;
    mem_patch(t, jb, 14);
    if (n > 14) { uint8_t np[18]; memset(np, 0x90, sizeof np); mem_patch(t+14, np, n-14); }
    return 1;
}
