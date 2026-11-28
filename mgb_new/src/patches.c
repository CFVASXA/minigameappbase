// patches.c —— 6 个 AOB 补丁（gate/ace load/ace flag/popup/HWID起跳）
#include "common.h"

int g_mode = 0;

void apply_bypass(uint8_t* base, size_t size) {
    size_t hits[8]; size_t n;

    if (g_mode & 1) {
        // gate 检测函数：jne->jmp 走 success path（组件初始化 + 返回 TRUE）
        n = aob_scan(base, size, "40 53 48 83 EC 30 48 8B D9 E8 ?? ?? ?? ?? 84 C0 75 21", hits, 8);
        if (n == 1) {
            uint8_t p[1] = {0xEB};
            mem_patch(base + hits[0] + 0x10, p, 1);
            mlogf("gate: jne->jmp 走success路径 @%zx", hits[0] + 0x10);
        } else mlogf("gate: 命中 %zu", n);
    }

    if (g_mode & 2) {
        // 过 ACE load：阻止 LoadLibraryW(ACE-Base64.dll)
        n = aob_scan(base, size, "48 8D 4C 24 20 FF 15 ?? ?? ?? ?? 48 89 05 ?? ?? ?? ?? 48 85 C0", hits, 8);
        if (n == 1) {
            uint8_t p[6] = {0x48, 0x31, 0xC0, 0x90, 0x90, 0x90};  // xor rax,rax
            mem_patch(base + hits[0] + 0x5, p, 6);
            mlogf("ace load: xor rax @%zx", hits[0] + 0x5);
        } else mlogf("ace load: 命中 %zu", n);
    }

    if (g_mode & 4) {
        // 过 ACE flag：je->jmp
        n = aob_scan(base, size, "48 8B F9 0F B6 05 ?? ?? ?? ?? 90 84 C0 0F 84 ?? ?? ?? ??", hits, 8);
        if (n == 1) {
            uint8_t p[6] = {0xE9, 0xDF, 0, 0, 0, 0x90};
            mem_patch(base + hits[0] + 0xD, p, 6);
            mlogf("ace flag: je->jmp @%zx", hits[0] + 0xD);
        } else mlogf("ace flag: 命中 %zu", n);
    }

    if (g_mode & 8) {
        // 过错误弹窗：uType -> 0x07（无弹窗）
        n = aob_scan(base, size, "41 B9 ?? ?? ?? ?? 4C 8D 05 ?? ?? ?? ?? 48 8D 15 ?? ?? ?? ?? 33", hits, 8);
        if (n == 1) {
            uint8_t p[6] = {0x41, 0xB9, 0x07, 0, 0, 0};
            mem_patch(base + hits[0], p, 6);
            mlogf("popup: uType->0x07 @%zx", hits[0]);
        } else mlogf("popup: 命中 %zu", n);
    }

    if (g_mode & 16) {
        // HWID 检测绕过（起跳 patch）
        n = aob_scan(base, size, "40 84 FF 0F 85 ?? ?? ?? ?? 4C 8D 4C 24 78 4C 8D 45 D8", hits, 8);
        if (n == 1) {
            uint8_t* jcc = base + hits[0] + 3;
            int32_t rel; memcpy(&rel, jcc + 2, 4);
            int32_t nrel = rel + 1;   // jmp 比 jne 短 1 字节
            uint8_t p[6] = {0xE9}; memcpy(p + 1, &nrel, 4); p[5] = 0x90;
            if (mem_patch(jcc, p, 6)) mlogf("HWID起跳①: jne->jmp @%zx", hits[0] + 3);
        } else mlogf("HWID起跳①: 命中 %zu", n);

        n = aob_scan(base, size, "84 C0 0F 84 ?? ?? ?? ?? 48 89 75 98 48 C7 45 B0 0F", hits, 8);
        if (n == 1) {
            uint8_t* jcc = base + hits[0] + 2;
            int32_t rel; memcpy(&rel, jcc + 2, 4);
            int32_t nrel = rel + 1;
            uint8_t p[6] = {0xE9}; memcpy(p + 1, &nrel, 4); p[5] = 0x90;
            if (mem_patch(jcc, p, 6)) mlogf("HWID起跳②: je->jmp @%zx", hits[0] + 2);
        } else mlogf("HWID起跳②: 命中 %zu", n);
    }
}
