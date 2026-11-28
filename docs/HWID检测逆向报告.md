# 迷你世界 HWID 检测逆向报告

> **目标文件**：`E:\miniworldLauncher\libiworld.dll`（游戏目录，x64）
> **SHA-256**：`71a49e1668feb809087af85101a87f06a1fa96e38557d42865448702daddd830`
> **工具**：IDA Pro 9.4（Hex-Rays）+ Capstone 5 + pefile
> **说明**：所有地址均为 **RVA**（相对模块基址，运行时 = 模块基址 + RVA）
> 配套文件：`HWID检测逆向报告.html`（交互版）、`HWID检测链路图.svg`（流程图）

---

## 一、核心结论（画重点）

**「读取本机 HWID 判断检测」的起跳地址有两条：**

| 起跳 | RVA | 指令 | 特征码 (AOB) |
|---|---|---|---|
| **起跳①** | **`0x5D32D1`** | `jne 0x5D3471` | **`40 84 FF 0F 85 9A 01 00 00`** |
| **起跳②** | **`0x5D32F2`** | `je 0x5D3471` | **`0F 84 79 01 00 00`** |

> 判断检测的本质：引擎读本机 HWID（多因子指纹）后，与注册表 `HKCU\Software\SysDevice_Miniw\deviceidd` 里**上次存储的 device id** 做一致性比对；不一致则走「重写」分支更新基准。

---

## 二、HWID 采集机制（多因子指纹）

本机 HWID 不是单一值，而是由**三个因子**拼接成的指纹字符串，采集函数为 **`0x5D3FA0`**，返回 `std::string`：

| 因子 | 来源 | 字符串 RVA |
|---|---|---|
| CPU Identifier | `HKLM\Hardware\Description\System\CentralProcessor\0\Identifier` | `0x5D409C` |
| 机器 GUID | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` | `0x5D43F2` |
| 盐值 | `"hello-miniworld"`（硬编码） | `0x5D4362` |

> **为什么「只改 MachineGuid」会被检测到**：因为 HWID 是多因子指纹，只随机化 MachineGuid 一个因子会破坏指纹内部一致性，引擎校验时前后对不上，触发退出。必须 hook 整个采集链路或判断门。

---

## 三、逐点详解

### 3.1 `0x5D3FA0` — HWID 采集函数

- **功能**：读取本机硬件指纹的唯一采集函数
- **签名**：`std::string hwid_collect()`（x64 MSVC 隐藏返回指针约定）
- **内部调用**：
  - `RegOpenKeyExW` @ `0x5D4440`（打开注册表键）
  - `RegQueryValueExW` @ `0x5D4478`（第一次读，取值类型/大小）
  - `RegQueryValueExW` @ `0x5D44DE`（第二次读，取实际值）
- **详细说明**：函数读 CPU Identifier + MachineGuid + "hello-miniworld" 盐值，拼成一个指纹字符串返回。这是整个 HWID 检测链的**数据源头**。所有后续判断、上报都基于这个返回值。

### 3.2 `0x5D303C` — 读 HWID 唯一调用点

- **功能**：调用 HWID 采集函数的唯一位置
- **指令**：`call 0x5D3FA0`
- **特征码**：`48 63 DA 48 8B F9 48 8D 4D 18 E8 ?? ?? ?? ?? 90 48 8D 55 18`（call 在匹配偏移 +10）
- **详细说明**：全镜像扫描确认**仅此一处**直接调用 `0x5D3FA0`，位于判断封装 `0x5D3010` 内部。这是「hook 采集返回值、整体替换指纹」的精确落点。前导指令 `lea rcx,[rbp+0x18]` 准备 `std::string` 返回槽。

### 3.3 `0x5D3010` — HWID 判断封装

- **功能**：把「读 HWID → 比较 deviceidd → 判断检测 → 上报」串起来的核心函数
- **签名**：`void sub_5D3010(char *Destination, int a2)`
- **唯一调用点**：`0x5D37D1`
- **伪代码（IDA Hex-Rays 还原）**：

```c
void sub_5D3010(char *Destination, int a2)
{
    sub_5D3FA0(v49);                         // 1. 读本机 HWID 指纹
    strncpy(Destination, v49, a2);           // 2. 输出给调用者

    // 3. 读注册表已存的 device id
    v9 = YXJzy7ZN(obj, HKCU, saved, "deviceidd", &v49);   // 4. 比较当前 vs 已存

    // 5. 判断检测：不一致则重写
    if (!v9 && RSgpQMAY(obj, HKCU, "Software", "SysDevice_Miniw")) {
        重写 deviceidd = 当前 hwid;          // 检测到变化 → 更新基准
    }

    // 6. 上报：GameData\Device\id2 / gentime2
}
```

- **详细说明**：这是检测的核心函数。它先读本机 HWID，再和注册表 `Software\SysDevice_Miniw\deviceidd` 里存储的上次 device id 比对。检测到不一致（换机/被篡改）就更新存储。两条起跳（`0x5D32D1`/`0x5D32F2`）都在这段逻辑里。

### 3.4 `0x5D31E6` — 比较调用点

- **功能**：比较「当前读到的 HWID」和「已存 deviceidd」
- **指令**：`call [rip+0xF5A58C]`（指向 libEngine 混淆导出 `YXJzy7ZN`）
- **特征码**：`48 C7 C2 01 00 00 80 48 8B CB FF 15 ?? ?? ?? ??`
- **参数（x64 调用约定）**：
  - `rcx` = winSystemInfo 对象
  - `rdx` = `0x80000001`（HKCU 句柄）
  - `r8` = 已存 deviceidd 值
  - `r9` = `"deviceidd"` 键名
  - 栈 = 当前 HWID
- **返回**：比较结果存入 `v9`（edi）
- **详细说明**：这是「一致性检测」的第一道比较。返回值决定后续 `0x5D32D1` 的跳转方向。

### 3.5 `0x5D32D1` — ★ 检测起跳①

- **功能**：一致性检测的第一道门
- **指令**：`test dil,dil` → `jne 0x5D3471`
- **特征码**：**`40 84 FF 0F 85 9A 01 00 00`**
- **语义**：`v9 ≠ 0`（当前 HWID == 已存 deviceidd，一致）→ 跳走到 `0x5D3471`，跳过「重写」分支
- **绕过改法**：将 6 字节 `jne`（`0F 85 9A 01 00 00`）改为 `jmp`（`E9 9E 01 00 00 90`），强制无条件走一致分支，跳过 deviceidd 比对/重写。

### 3.6 `0x5D32F2` — ★ 检测起跳②

- **功能**：一致性检测的第二道门
- **指令**：`test al,al` → `je 0x5D3471`
- **特征码**：**`0F 84 79 01 00 00`**
- **语义**：第二判断函数（libEngine 混淆导出 `RSgpQMAY`）返回 0 → 跳走，跳过重写分支
- **详细说明**：两道门（`0x5D32D1` + `0x5D32F2`）共同构成 `if (!v9 && RSgpQMAY(...))` 的汇编实现。`&&` 短路：第一道不满足直接跳，满足才进第二道判断。

### 3.7 `0x5D338B` — 重写 deviceidd

- **功能**：检测到 HWID 变化时，把新 HWID 写回注册表
- **指令**：`call [rip+0xF5A3EF]`（libEngine 混淆导出 `EobPUobK2pl`）
- **特征码**：`48 C7 C2 01 00 00 80 48 8B CB FF 15 ?? ?? ?? ??`
- **详细说明**：这是「不一致」分支的落地动作——更新 `deviceidd` 基准值。绕过时通常不会走到这里（起跳①②已跳过）。

### 3.8 `0x5D37D1` — 判断封装唯一调用点

- **功能**：进入 HWID 检测链路的入口
- **指令**：`call 0x5D3010`
- **详细说明**：上层逻辑调用 `0x5D3010` 的唯一位置。整个「读 HWID → 判断检测」链路由这里触发。

---

## 四、完整地址表

| # | 功能 | RVA | 指令 | 特征码 (AOB) |
|---|---|---|---|---|
| 1 | HWID 采集函数 | `0x5D3FA0` | 返回 std::string | — |
| 2 | 读 HWID 调用点 | `0x5D303C` | `call 0x5D3FA0` | `48 63 DA 48 8B F9 48 8D 4D 18 E8 ?? ?? ?? ?? 90 48 8D 55 18` |
| 3 | HWID 判断封装 | `0x5D3010` | — | — |
| 4 | 比较调用点 | `0x5D31E6` | `call [rip+…]` | `48 C7 C2 01 00 00 80 48 8B CB FF 15 ?? ?? ?? ??` |
| 5 | **检测起跳①** | **`0x5D32D1`** | `jne 0x5D3471` | **`40 84 FF 0F 85 9A 01 00 00`** |
| 6 | 第二判断调用 | `0x5D32EA` | `call [rip+…]` | `48 8B CB FF 15 ?? ?? ?? ?? 84 C0` |
| 7 | **检测起跳②** | **`0x5D32F2`** | `je 0x5D3471` | **`0F 84 79 01 00 00`** |
| 8 | 重写 deviceidd | `0x5D338B` | `call [rip+…]` | `48 C7 C2 01 00 00 80 48 8B CB FF 15 ?? ?? ?? ??` |
| 9 | 上层调用点 | `0x5D37D1` | `call 0x5D3010` | — |

---

## 五、Hook 绕过方案

### 方案① 底层 API hook（推荐）
- **落点**：`ADVAPI32!RegQueryValueExW`
- **原理**：inline-hook 该 API 本身，命中 `MachineGuid` / `Identifier` 返回「进程内一致」的随机假值。
- **覆盖范围**：全链路。libEngine.dll 直接导入、libiworld.dll 经 IAT（`0x1528038`）间接调用，最终都落到这个 API。

### 方案② 起跳 patch
- **落点**：`0x5D32D1`
- **原理**：`jne` → `jmp`，强制走一致分支，跳过 deviceidd 比对/重写。

### 方案③ 采集 detour
- **落点**：`0x5D303C`
- **原理**：拦截 `0x5D3FA0` 返回值，整体替换指纹 std::string。

> **关键结论**：libiworld.dll 不直接导入 `RegQueryValueExW`，而是经 IAT 间接调用；libEngine.dll 直接导入。因此「只 patch libiworld 某个 call 点」覆盖不全，**inline-hook `ADVAPI32!RegQueryValueExW` 本身**才能同时覆盖两条调用链，从源头 hook 绕过。

---

## 六、关键注册表项

| 名称 | 路径 | 作用 |
|---|---|---|
| deviceidd | `HKCU\Software\SysDevice_Miniw\deviceidd` | 上次存的 device id（一致性比对基准） |
| MachineGuid | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` | 机器 GUID 因子 |
| CPU Identifier | `HKLM\Hardware\Description\System\CentralProcessor\0\Identifier` | CPU 因子 |
