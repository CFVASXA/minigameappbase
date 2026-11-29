# MiniGameAppBase

> 迷你世界客户端的**反作弊绕过与硬件指纹随机化**逆向工程项目。

## 简介

MiniGameAppBase 是一个针对《迷你世界》（`minigameapp.exe`）游戏客户端的**进程内运行时补丁框架**。项目以「DLL 代理加载」为入口，在不修改游戏原始二进制的前提下，通过 **AOB 特征码扫描定位 + 内存补丁 + Inline Hook + API Hook** 四类技术手段，对游戏客户端的关键环节实施运行时干预：

1. **反作弊保护绕过** —— 精准定位并改写 ACE（Anti-Cheat Expert）的检测分支，使客户端在补丁环境下不再触发安全组件校验、不弹「Security component error」、不因反作弊检测而强制退出，最终正常进入游戏大厅与本地玩家阶段。
2. **硬件指纹随机化** —— 钩取底层注册表读取 API，对参与机器码计算的硬件标识（`MachineGuid`、`ProcessorNameString` 等）返回**进程内一致、每次启动重新生成**的随机值，实现设备指纹的动态漂移。
3. **错误弹窗拦截** —— 钩取 `MessageBoxW`，按标题/文本特征静默屏蔽 ACE 相关的非致命错误弹窗。
4. **游戏内欢迎语** —— 透明分层窗口 + GDI+ 渲染，两阶段播放：屏幕中央开场大字 → 右下角滑入品牌卡片，跟随游戏窗口实时定位。
5. **注入器** —— END 键呼出的 GDI+ 深色 UI，支持模块枚举、加载/卸载 DLL、隐藏模块（PEB 摘链）。

整套方案以单一 DLL（`MiniGameAppBase.dll`）承载，配合一个最小有效 PE（`ACE-Base64.dll`）占位，即完成从加载到运行的完整链路接管，具备**零文件篡改、可配置开关（`MGB_MODE` 位掩码）、模块化可维护**等工程特性。

## 效果

- 游戏窗口「迷你世界」正常打开，UI 渲染正常
- 无 ACE 弹窗、无 Security 错误、无崩溃
- 进入主菜单后自动播放欢迎语（开场大字 → 右下角卡片）
- END 键呼出注入器，模块管理、隐藏、卸载保护

## 实现原理

游戏启动时加载 `MiniGameAppBase.dll`，DLL 的 `Ordinal1` 导出被调用后：

```
Ordinal1
 ├─ 加载 libiworld.dll
 ├─ AOB 特征码扫描定位关键代码 → 内存补丁（6 处）
 ├─ Hook RegQueryValueExW → HWID 随机化
 ├─ Hook MessageBoxW     → 弹窗拦截
 ├─ Hook 退出函数         → 退出路径追踪
 ├─ VEH 崩溃处理          → 插件白名单修复
 ├─ 欢迎语 overlay 线程    → 检测进主菜单后播两阶段
 ├─ 注入器热键线程        → END 呼出
 └─ 调用引擎入口 engine(0,0,"apiid=110",1)
```

## 补丁清单（libiworld.dll，AOB 定位）

| 功能 | 地址 | 补丁 |
|---|---|---|
| 过检测 gate（走 success 路径） | `0x5deff0` | `jne→jmp` |
| 过 ACE load（不加载 ACE-Base64.dll） | `0x145a4ca` | `xor rax,rax` |
| 过 ACE flag | `0x5812bb` | `je→jmp` |
| 过错误弹窗（静默） | `0x58137e` | `uType→0x07` |
| HWID 检测绕过起跳①② | `0x5d32d1`/`0x5d32f2` | `jne/je→jmp` |

引擎入口：`0x819d60`。

## 目录结构

```
mgb_new/
├── src/
│   ├── main.c       主入口（Ordinal1~5 + DllMain + 插件加载 + 引擎调用）
│   ├── patches.c    6 处 AOB 补丁
│   ├── hwid.c       HWID 随机化（RegQueryValueExW hook）
│   ├── popup.c      弹窗拦截（MessageBoxW hook）
│   ├── exitlog.c    退出路径追踪（6 个退出函数 hook）
│   ├── crash.c      VEH 崩溃处理（插件白名单修复）
│   ├── util.c       AOB 扫描 / LDE 指令解码 / inline-hook
│   ├── log.c        日志
│   ├── injector.cpp END 键注入器（GDI+ 深色 UI）
│   ├── overlay.cpp  欢迎语（两阶段：开场大字 → 右下角卡片）
│   └── common.h     公共头
├── build2.bat       编译脚本
├── build_ace.bat    编译 ACE stub
├── ace_stub.c       最小有效 PE（替代损坏的 ACE-Base64.dll）
└── MiniGameAppBase.def
```

## 编译

```
build2.bat    # 需改脚本里的 MSVC/SDK 路径，产出 MiniGameAppBase.dll
build_ace.bat # 产出 ACE-Base64.dll（放游戏目录 AntiCheatExpert/）
```

## 使用

```
set MGB_MODE=31      # 全补丁（bit0..bit4）
start minigameapp.exe
```

把 `MiniGameAppBase.dll` 复制到游戏目录（如 `D:\miniworldLauncher\`），`ACE-Base64.dll` 复制到 `AntiCheatExpert\` 覆盖损坏文件。

`MGB_MODE` 位掩码：bit0 过 gate / bit1 过 ACE load / bit2 过 ACE flag / bit3 过弹窗 / bit4 HWID 绕过。

游戏内按 **END** 呼出注入器，按 **ESC** 关闭。

## 更新说明（Changelog）

### 2026-11-29

- **欢迎语重做（两阶段）**：屏幕中央开场大字「欢迎使用 CK 独家 ACE」→ 右下角滑入卡片「CK 独家 ACE / 请遵守游戏规则，共享公平竞技」。检测 `GameApp.log` 出现 `LoadStage_Done`/`MainMenuStage`（进主菜单）后才播、最多等 90 秒，修复「资源加载期就播完、玩家看不到」的问题。
- **注入器 UI 大重构（v5）**：圆角窗口 + DWM 阴影、自绘深色滚动条（滚轮 + 拖拽）、ESC 关闭、卸载保护黑名单、按钮按下态、窗口淡入动画。
- **LDE 指令解码器全面增强**：覆盖 `0F B6/B7/BE/BF`(movzx/movsx)、`0F 40-4F`(cmovcc)、`0F 90-9F`(setcc)、`0F AF/B0/B1/B3/A0/A1`、`0F A4/A5/AC/AD`(shld/shrd) 及完整 ModRM(SIB+disp)，修复 `RtlExitUserProcess` 等函数 hook 失败。
- **inline-hook 跳板正规化**：trampoline 从 `.data` 段数组改为 `VirtualAlloc(PAGE_EXECUTE_READWRITE)`，规避 DEP/CFG 拦截风险。
- **修复**：列表滚动后自绘滚动条不同步（ListBox 子类化）、关闭按钮点击被拖拽吞掉、`WM_QUIT` 残留导致窗口秒关、注入器加载 DLL 未登记插件白名单。

### 2026-11-28

- 初始版本：模块化拆分 + 6 个 AOB 补丁 + HWID 真随机 + 弹窗拦截 + 崩溃修复白名单 + 退出日志 hook。

## 踩过的坑

1. gate 必须 `jne→jmp` 走 success 路径（做组件初始化），不能入口直返 TRUE。
2. `AntiCheatExpert\ACE-Base64.dll` 必须是有效 PE，否则系统 loader 弹「损坏的映像」；删掉又会弹「Security component error」，所以放一个空 stub DLL。
3. LDE 指令长度解码必须覆盖 `xor`(`0x33`)、`cmp`(`0x39`)、`movzx`(`0F B7`) 等 opcode，否则 MessageBoxW、RtlExitUserProcess 等函数 hook 失败。
4. inline-hook 的 trampoline 必须放可执行内存（`VirtualAlloc`），不能写 `.data` 段（DEP/CFG 会拦截）。
5. 欢迎语必须等游戏进主菜单（读 `GameApp.log` 的 `LoadStage_Done`/`MainMenuStage`）再播，否则在资源加载期就播完、玩家看不到。

## 免责声明

仅用于逆向工程研究与运行时安全技术学习，请在合法授权环境中使用。
