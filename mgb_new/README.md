# MiniGameAppBase.dll — 过 ACE / HWID 补丁模块（成品）

只劫持 `MiniGameAppBase.dll` 这一个文件，让游戏正常打开。导出 `Ordinal1`（代理入口），
由 `minigameapp.exe` 加载后：加载 `libiworld.dll` → 打内存补丁 → 调用引擎入口。

## 目录结构（模块化）

```
mgb_new/
├── src/
│   ├── common.h   公共头（include + 跨模块声明）
│   ├── main.c     主入口（Ordinal1 + DllMain + 引擎调用）
│   ├── log.c      日志
│   ├── util.c     AOB 扫描 / 内存补丁 / 指令解码 / inline-hook
│   ├── crash.c    VEH 崩溃处理器
│   ├── patches.c  6 个 AOB 补丁（gate/ace/popup/HWID起跳）
│   ├── exitlog.c  退出日志 hook
│   ├── hwid.c     HWID 真随机（RegQueryValueExW hook）
│   └── popup.c    弹窗拦截（MessageBoxW hook）
├── build2.bat     编译脚本
├── MiniGameAppBase.def
└── MiniGameAppBase.dll（成品）
```

## 补丁清单（全部 AOB 唯一性已验证）

| 位 | 值 | 功能 | 地址 | 补丁 |
|---|---|---|---|---|
| bit0 | 1 | 过检测 gate（jne→jmp 走 success 路径） | `0x5deff0` | `75→EB` |
| bit1 | 2 | 过 ACE load（阻止加载 ACE-Base64.dll） | `0x145a4ca` | `48 31 C0 90 90 90` |
| bit2 | 4 | 过 ACE flag（跳过致命错误 REPORT+弹窗） | `0x5812bb` | `E9 DF 00 00 00 90` |
| bit3 | 8 | 过弹窗（uType→0x07 静默） | `0x58137e` | `41 B9 07 00 00 00` |
| bit4 | 16 | HWID 检测绕过起跳①②（jne/je→jmp） | `0x5d32d1`/`0x5d32f2` | `E9 rel32 90` |

引擎入口：`0x819d60`（函数序言 AOB 直接命中，参数 `engine(0,0,"apiid=110",1)`）。

## 附加 hook（运行时）

- **HWID 真随机**：hook `RegQueryValueExW`，对 `MachineGuid` / `ProcessorNameString` / `Identifier`
  返回进程内一致的随机值（每次启动重新生成 = 真随机）。
- **弹窗拦截**：hook `MessageBoxW`，屏蔽 `Security Error` / `Security component error` / `ACE-Base64` 弹窗。

## 逻辑要点（踩过的坑）

1. **gate 补丁必须用 `jne→jmp`（走 success 路径）**，不能用「入口直返 TRUE」——
   success 路径 `0x5df013` 会做完整组件初始化，入口直返会跳过初始化导致后续逻辑失败。
2. **HWID 双重方案**：起跳 patch（跳过 deviceidd 一致性检测）+ RegQueryValueExW hook（真随机）。
3. **LDE 必须覆盖 `0x33`(xor)/`0x39`(cmp) 等 opcode**，否则 MessageBoxW（`xor r11d,r11d` 开头）hook 失败。

## 编译

```
build2.bat   # 硬编码 MSVC 14.52 + Win SDK 10.0.26100.0 路径，产出 MiniGameAppBase.dll
```

## 使用

```
设置环境变量 MGB_MODE 后启动 minigameapp.exe：
  MGB_MODE=31  # 全补丁（过检测+过ACE+过弹窗+HWID起跳）+ HWID随机 + 弹窗拦截
  MGB_MODE=0   # 零补丁（只复刻参考副本启动引擎，用于对比）
```

部署：把 `MiniGameAppBase.dll` 复制到游戏目录（如 `D:\miniworldLauncher\`）。

## 已知状态

- 6 补丁 + HWID 随机 + 弹窗拦截全部生效，无崩溃。
- 游戏能跑到 `CLIENT_LOCALPLAYER`（本地玩家阶段）。
- 直接启动 `minigameapp.exe` 缺完整 launcher 登录态，在 hotfix 检测后退退出——启动方式问题，非补丁问题。
