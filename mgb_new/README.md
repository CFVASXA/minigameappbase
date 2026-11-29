# MiniGameAppBase.dll — 过 ACE / HWID 补丁模块（成品）

只劫持 `MiniGameAppBase.dll` 这一个文件，让游戏正常打开。导出 `Ordinal1`~`Ordinal5`（代理入口），
由 `minigameapp.exe` 加载后：加载 `libiworld.dll` → 打内存补丁 → 调用引擎入口 → 安装运行时代理。

## 目录结构（模块化）

```
mgb_new/
├── src/
│   ├── common.h    公共头（include + 跨模块声明）
│   ├── main.c      主入口（Ordinal1~5 + DllMain + 插件加载 + 引擎调用）
│   ├── log.c       日志（写游戏目录 mgb_new.log）
│   ├── util.c      AOB 扫描 / 内存补丁 / LDE 指令解码 / inline-hook(VirtualAlloc)
│   ├── crash.c     VEH 崩溃处理器（插件白名单修复）
│   ├── patches.c   6 个 AOB 补丁（gate/ace/popup/HWID起跳）
│   ├── exitlog.c   退出日志 hook（6 个退出路径）
│   ├── hwid.c      HWID 真随机（RegQueryValueExW hook）
│   ├── popup.c     弹窗拦截（MessageBoxW hook）
│   ├── injector.cpp END 键注入器（GDI+ 深色 UI：圆角阴影/自绘滚动条/卸载保护）
│   └── overlay.cpp 欢迎语（两阶段：开场大字 → 右下角卡片，等进主菜单才播）
├── build2.bat      编译脚本（MSVC 14.52 + SDK 10.0.26100.0）
├── MiniGameAppBase.def
└── MiniGameAppBase.dll（成品）
```

## 补丁清单（全部 AOB 唯一性已验证，MGB_MODE 位掩码）

| 位 | 值 | 功能 | 地址 | 补丁 |
|---|---|---|---|---|
| bit0 | 1 | 过检测 gate（jne→jmp 走 success 路径） | `0x5deff0` | `75→EB` |
| bit1 | 2 | 过 ACE load（阻止加载 ACE-Base64.dll） | `0x145a4ca` | `48 31 C0 90 90 90` |
| bit2 | 4 | 过 ACE flag（跳过致命错误 REPORT+弹窗） | `0x5812bb` | `E9 DF 00 00 00 90` |
| bit3 | 8 | 过弹窗（uType→0x07 静默） | `0x58137e` | `41 B9 07 00 00 00` |
| bit4 | 16 | HWID 检测绕过起跳①②（jne/je→jmp） | `0x5d32d1`/`0x5d32f2` | `E9 rel32 90` |

引擎入口：`0x819d60`（函数序言 AOB 直接命中，参数 `engine(0,0,"apiid=110",1)`）。

## 运行时代理（始终生效，不依赖 MGB_MODE）

- **HWID 真随机**：hook `RegQueryValueExW`，对 `MachineGuid` / `ProcessorNameString` / `Identifier`
  返回进程内一致的随机值（每次启动重新生成 = 真随机）。
- **弹窗拦截**：hook `MessageBoxW`，屏蔽 `Security Error` / `Security component error` / `ACE-Base64` 弹窗。
- **退出日志**：hook `ExitProcess` / `TerminateProcess` / `NtTerminateProcess` / `RtlFailFast` / `abort` /
  `RtlExitUserProcess`，记录退出调用点。
- **崩溃修复**：VEH 捕获插件（plugins/ 目录 + 注入器加载）崩溃，读写违规重定向到安全内存，
  游戏本体/系统崩溃一律不碰。
- **欢迎语**：两阶段。阶段1 屏幕中央大字「欢迎使用 CK 独家 ACE」淡入淡出；
  阶段2 右下角滑入卡片「CK 独家 ACE / 请遵守游戏规则，共享公平竞技」。
  检测 `GameApp.log` 出现 `LoadStage_Done`/`MainMenuStage`（进主菜单）后才播，最多等 90 秒。
- **注入器**：END 键呼出。GDI+ 深色 UI：圆角窗口 + DWM 阴影、自绘深色滚动条（滚轮+拖拽）、
  ESC 关闭、卸载保护黑名单（系统/游戏核心 DLL 禁止卸载）、模块隐藏（PEB 摘链）。

## 逻辑要点（踩过的坑）

1. **gate 补丁必须用 `jne→jmp`（走 success 路径）**，不能用「入口直返 TRUE」——
   success 路径会做完整组件初始化，入口直返会跳过初始化导致后续逻辑失败。
2. **HWID 双重方案**：起跳 patch（跳过 deviceidd 一致性检测）+ RegQueryValueExW hook（真随机）。
3. **LDE 必须覆盖 `0x0F B6/B7`(movzx) 等 opcode**，否则 `RtlExitUserProcess`（`movzx` 开头）hook 失败；
   现已覆盖 movzx/movsx/cmovcc/setcc/imul/cmpxchg/shld/shrd 及完整 ModRM(SIB+disp)。
4. **inline-hook trampoline 用 VirtualAlloc(PAGE_EXECUTE_READWRITE)**，不能写在 .data 段（DEP/CFG 拦截风险）。
5. **欢迎语必须等游戏进主菜单再播**，否则在资源加载期就播完、玩家看不到。

## 编译

```
build2.bat   # 硬编码 MSVC 14.52 + Win SDK 10.0.26100.0 路径，产出 MiniGameAppBase.dll
```

## 使用

```
设置环境变量 MGB_MODE 后启动 minigameapp.exe：
  MGB_MODE=31  # 全补丁（过检测+过ACE+过弹窗+HWID起跳）+ 全部运行时 hook
  MGB_MODE=0   # 零补丁（只复刻参考副本启动引擎，运行时 hook 仍生效）
```

部署：把 `MiniGameAppBase.dll` 复制到游戏目录（如 `D:\miniworldLauncher\`）。
游戏内按 **END** 呼出注入器，按 **ESC** 关闭。

## 更新说明（Changelog）

### 2026-11-29

- **欢迎语重做（两阶段）**：屏幕中央开场大字「欢迎使用 CK 独家 ACE」→ 右下角滑入卡片
  「CK 独家 ACE / 请遵守游戏规则，共享公平竞技」。检测 `GameApp.log` 出现
  `LoadStage_Done` / `MainMenuStage`（进主菜单）后才播、最多等 90 秒，修复「资源加载期就播完、玩家看不到」的问题。
- **注入器 UI 大重构（v5）**：圆角窗口 + DWM 阴影、自绘深色滚动条（滚轮 + 拖拽）、
  ESC 关闭、卸载保护黑名单（系统/游戏核心/自身 DLL 禁止卸载）、按钮按下态、窗口淡入动画、状态栏状态点。
- **LDE 指令解码器全面增强**：覆盖 `0F B6/B7/BE/BF`(movzx/movsx)、`0F 40-4F`(cmovcc)、
  `0F 90-9F`(setcc)、`0F AF/B0/B1/B3/A0/A1`、`0F A4/A5/AC/AD`(shld/shrd) 及完整 ModRM(SIB+disp)，
  修复 `RtlExitUserProcess` 等函数 hook 失败。
- **inline-hook 跳板正规化**：trampoline 从 `.data` 段数组改为 `VirtualAlloc(PAGE_EXECUTE_READWRITE)`，
  规避 DEP/CFG 拦截风险，签名简化为 `inline_hook(target, detour, &tramp)`。
- **修复**：列表滚动后自绘滚动条不同步（ListBox 子类化）、关闭按钮点击被拖拽吞掉（独立命中区）、
  `WM_QUIT` 残留导致窗口秒关（打开前清空队列）、注入器加载 DLL 未登记插件白名单（崩溃时不修复）。

### 2026-11-28

- 初始版本：模块化拆分 + 6 个 AOB 补丁 + HWID 真随机 + 弹窗拦截 + 崩溃修复白名单 + 退出日志 hook。

## 已知状态

- 6 补丁 + HWID 随机 + 弹窗拦截 + 欢迎语 + 注入器全部生效。
- 通过 launcher 登录后启动可进主菜单；欢迎语在进主菜单后正常播放。
- 直接启动 `minigameapp.exe` 缺完整 launcher 登录态，在 hotfix 检测后退退出——启动方式问题，非补丁问题。
