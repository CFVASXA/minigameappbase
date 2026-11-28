# MiniGameAppBase

> 面向 Windows x64 游戏客户端的**运行时兼容性适配层**（Runtime Compatibility Layer）

[![Platform](https://img.shields.io/badge/platform-Windows%20x64-blue)]()
[![Language](https://img.shields.io/badge/language-C11-brightgreen)]()
[![Build](https://img.shields.io/badge/build-MSVC%2014.52-blueviolet)]()
[![License](https://img.shields.io/badge/license-MIT-yellow)]()

MiniGameAppBase 是一套轻量级的进程内运行时适配框架。它在不修改目标二进制的前提下，通过 **PE 模块代理（DLL Proxying）** 接管加载流程，并借助 **AOB（Array-of-Bytes）特征码定位** 与 **内存补丁 / Inline Hook** 技术，对客户端运行环境进行动态、可逆的运行时调整。

---

## ✨ 设计目标

| 目标 | 说明 |
|---|---|
| **零二进制侵入** | 不改写原始 `.exe` / `.dll` 文件，全部调整发生在进程内存中 |
| **可逆 & 可配置** | 通过环境变量 `MGB_MODE` 位掩码按需启用，随时可回退 |
| **模块化** | 单一职责拆分，`src/` 下 9 个源文件，边界清晰、易维护 |
| **可观测** | 内置结构化日志、VEH 崩溃回溯、退出路径追踪 |

---

## 🏗️ 技术架构

```
┌─────────────────────────────────────────────────────────────┐
│                    minigameapp.exe（宿主进程）               │
│  ┌───────────────────────────────────────────────────────┐  │
│  │           MiniGameAppBase.dll（代理模块）             │  │
│  │                                                       │  │
│  │   Ordinal1 ──► 加载 libiworld.dll                     │  │
│  │      │                                               │  │
│  │      ├── patches.c    AOB 定位 + 内存补丁（6 项）      │  │
│  │      ├── hwid.c       硬件指纹随机化（API Hook）       │  │
│  │      ├── popup.c      异常弹窗拦截（API Hook）         │  │
│  │      ├── exitlog.c    退出路径追踪（Inline Hook）      │  │
│  │      ├── crash.c      VEH 崩溃回溯                     │  │
│  │      └── util.c       AOB 扫描 / 指令解码 / Hook 基元   │  │
│  │                                                       │  │
│  │   └──► 调用引擎入口 engine(0, 0, "apiid=110", 1)       │  │
│  └───────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

### 核心机制

1. **PE 模块代理**：导出 `Ordinal1` 作为代理入口，由宿主进程加载后接管初始化流程。
2. **AOB 特征码扫描**：`??` 通配符匹配，在 30MB 级模块中毫秒级定位关键代码点。
3. **Inline Hook**：自研 x64 指令长度解码器（覆盖常见 opcode 与 SIB/RIP 相对寻址），14 字节跳板 + Trampoline 回跳。
4. **API Hook**：对 `RegQueryValueExW` / `MessageBoxW` 等系统 API 做进程内钩取，实现指纹随机化与弹窗拦截。
5. **VEH**：向量化异常处理器，崩溃时完整回溯调用栈（含手动栈扫描兜底）。

---

## 📦 目录结构

```
MiniGameAppBase/
├── src/
│   ├── common.h     公共头（include + 跨模块声明）
│   ├── main.c       主入口（Ordinal1 + DllMain + 引擎调用）
│   ├── log.c        日志子系统
│   ├── util.c       AOB 扫描 / 内存补丁 / 指令解码 / inline-hook
│   ├── crash.c      VEH 崩溃处理器
│   ├── patches.c    6 项 AOB 运行时补丁
│   ├── exitlog.c    退出路径追踪 hook
│   ├── hwid.c       硬件指纹随机化
│   └── popup.c      异常弹窗拦截
├── build2.bat       编译脚本（主模块）
├── build_ace.bat    编译脚本（ACE 兼容 stub）
├── ace_stub.c       最小有效 PE（兼容性占位）
├── MiniGameAppBase.def
└── docs/            逆向工程报告
```

---

## 🔧 构建

**环境要求**：Visual Studio 2015+ 或 MSVC 工具链，Windows SDK 10。

```bat
:: 编辑 build2.bat 中的 MSVC / SDK 路径后执行
build2.bat
```

产物：`MiniGameAppBase.dll`（x64）。

---

## 🚀 使用

```bat
:: 全功能（位掩码 31 = bit0..bit4 全开）
set MGB_MODE=31
start minigameapp.exe

:: 零补丁（仅代理加载引擎，用于对照）
set MGB_MODE=0
start minigameapp.exe
```

位掩码定义见 `src/patches.c`。

---

## 🧠 技术细节

- **指令长度解码**：手写 x64 LDE，覆盖 `mov/lea/xor/cmp/sub/test/add`、SIB、RIP 相对、`0F 05 syscall`、`CD int` 等，为 Inline Hook 提供精确的指令边界判定。
- **硬件指纹随机化**：以高熵种子（QPC / TickCount / 地址熵 / PID）生成进程内一致的随机硬件标识，每次启动重新生成。
- **弹窗拦截**：钩取 `MessageBoxW`，按标题/文本特征静默屏蔽非致命弹窗。

---

## ⚠️ 免责声明

本项目仅用于**逆向工程研究、软件兼容性与运行时安全技术学习**。请遵守当地法律法规，仅在拥有合法授权的环境中使用。

---

## 📄 License

MIT License
