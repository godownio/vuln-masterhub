---
id: code-analysis-reverse-anti-debug-software-breakpoint-function-crc-checksum
title: '软件断点(0xCC)检测的函数级校验和：CalcFuncCrc 累加 DebuggeeFunction..DebuggeeFunctionEnd 字节与 g_origCrc 比对，需 #pragma auto_inline(off)、/INCREMENTAL:NO 防跳转桩；绕过是定位校验代码并篡改返回值/预期常量'
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: software-breakpoint-function-crc-checksum-detection
tags:
- windows
- anti-debug
- software-breakpoint
- crc
- checksum
- int3
- 204
- reverse-engineering
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1313
  verified_at: '2026-12-15T22:43:02+08:00'
  notes: 已对照原文全文（无图）核对：CalcFuncCrc 字节累加、DebuggeeFunction..DebuggeeFunctionEnd、g_origCrc=0x2bd0、#pragma auto_inline(off)、/INCREMENTAL:NO 避免 jmp thunk(013C16DB jmp 013C4950)、绕过为改比较/返回值，均与原文一致。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-software-breakpoint-function-crc-checksum/
draft: false
kb_aliases:
- 软件断点检测
- 函数校验和反调试
- CalcFuncCrc
- 0xCC 检测
- int 3h 断点字节校验
- /INCREMENTAL:NO 校验和
- DebuggeeFunctionEnd 边界技巧
---

## 一句话结论

软件断点靠把目标字节改写成 `0xCC`（int 3h，0xCC 操作码）实现，所以样本可对受保护函数做字节级校验和来发现它被下了断点：`CalcFuncCrc(DebuggeeFunction, DebuggeeFunctionEnd)` 逐字节相加得 CRC 与全局 `g_origCrc` 比较，不等即判调试退出。让边界可控需 `#pragma auto_inline(off)`（防内联）与紧邻的空函数 `DebuggeeFunctionEnd()` 作结束地址，且必须 `/INCREMENTAL:NO` 链接（否则增量链接会在函数头放 `jmp thunk` 相对跳转指令）。绕过没有通用办法：找到算校验和的代码，把其返回值/存放预期校验和的变量用常量替换（patch 比较结果）。

## 原理

- **软件断点的痕迹**：IA-32 下调试器把 `int 3h`（0xCC）写入目标指令位置，CPU 执行到该字节即陷入调试器。断点在位时函数字节被改写 → 代码段字节的 CRC 必然变化。
- **校验和实现**：`DWORD CalcFuncCrc(PUCHAR funcBegin, PUCHAR funcEnd){ DWORD crc=0; for(; funcBegin<funcEnd; ++funcBegin) crc += *funcBegin; return crc; }`。以 `DebuggeeFunction` 为起点、`DebuggeeFunctionEnd` 为终点把函数体逐字节累加，与编译期/原值 `g_origCrc`（文中 0x2bd0）比较，不等就 `exit(-1)`。
- **边界控制**：用 `#pragma auto_inline(off)` 防止编译器把 `DebuggeeFunction` 内联/重排；按链接顺序函数连续放置，紧跟在后面的空函数 `DebuggeeFunctionEnd` 的起始地址即校验终点（末地址技巧）。
- **/INCREMENTAL:NO 的必要性**：开启增量链接时，函数可能变成 `jmp DebuggeeFunction (013C4950h)` 相对跳转桩，`CalcFuncCrc` 读到的是跳转桩字节而不是函数实体，校验和与预期不符/失效——原文特地说只有设置 `/INCREMENTAL:NO` 才成立。
- **为什么可绕**：检测只是样本内部的数值比较。断点被发现的前提是调试器改了字节（软件断点）；把校验比较结果改成相等、或用不改代码字节的硬件断点，检测即失效。

## 触发条件

- 目标 Windows PE 对关键函数/代码段做字节级 CRC/校验和检测（或扫描 0xCC），以软件断点会改字节为前提；
- 分析者用下软件断点的方式调试，且校验目标正是被下断点的函数；
- 样本的校验结果只影响一个可定位的比较/分支。

## 利用步骤

1. 在 IDA/x64dbg 搜 `0xCC`/`int 3` 扫描或校验和特征（循环累加字节、与常量比较），定位 `CalcFuncCrc` 类函数及 `g_origCrc` 常量。
2. 绕过方式一（patch 比较）：在 CRC 比较处把条件跳转改成恒等（或把 `g_origCrc` 改成运行时算出的值），消除字节被改带来的差异。
3. 绕过方式二（改返回值）：把 `CalcFuncCrc` 的返回值固定为预期常量/原值，让后续比较恒成立。
4. 调试时对关键函数改用硬件断点（DR0–DR3）避免写入 0xCC；若仍被 CRC 抓住，用第 2、3 步 patch。
5. 继续运行确认不再触发退出。

## PoC

```c
DWORD CalcFuncCrc(PUCHAR funcBegin, PUCHAR funcEnd)
{
    DWORD crc = 0;
    for (; funcBegin < funcEnd; ++funcBegin) crc += *funcBegin;
    return crc;
}
#pragma auto_inline(off)
VOID DebuggeeFunction()
{
    int calc = 0; calc += 2; calc <<= 8; calc -= 3;
}
VOID DebuggeeFunctionEnd() {};
#pragma auto_inline(on)

DWORD g_origCrc = 0x2bd0;   // 原函数体字节和
int main() {
    DWORD crc = CalcFuncCrc((PUCHAR)DebuggeeFunction, (PUCHAR)DebuggeeFunctionEnd);
    if (g_origCrc != crc) { /* debugger detected */ exit(-1); }
    return 0;
}
```

```text
# 链接要求：/INCREMENTAL:NO
# 否则函数会变成相对跳转桩：
# DebuggeeFunction:
# 013C16DB  jmp  DebuggeeFunction (013C4950h)
```

## 变体与关联

- **变体**：0xCC 字节扫描、代码段 CRC32/页哈希、内存与磁盘映像比对、校验和 + 时间/异常多信号组合。
- **关联**：[[code-analysis-reverse-anti-debug-exception-timing-checksum-bypass]]（SEH/INT 2D/TF/RDTSC/0xCC/CRC 家族卡，含校验和概念）、[[code-analysis-reverse-anti-debug-kernel-writedr-clear-hardware-breakpoints]]（硬件断点相关）、[[code-analysis-reverse-anti-debug-hardware-breakpoint-getthreadcontext-dr-mhook-ntgetcontextthread]]（DR 检测与绕过同文）。
- **边界**：若样本对校验和代码本身再做校验/有多处交叉校验，单点 patch 会被发现；直接改字节仍是软件断点最易被检测的特点，优先用硬件断点。

## 检测与防御

- **样本侧**：代码中存在字节累加/CRC 循环并与常量比较；`/INCREMENTAL:NO` 编译选项与空函数边界桩 `DebuggeeFunctionEnd` 是校验和实现的典型特征。
- **分析侧**：定位比较点改跳转、改 `g_origCrc` 或改 `CalcFuncCrc` 返回值为原值；对目标函数用硬件断点。
- **加固**：把校验分散到多函数/多线程并交叉验证；校验和常量不硬编码为单一立即数（运行时派生）。
