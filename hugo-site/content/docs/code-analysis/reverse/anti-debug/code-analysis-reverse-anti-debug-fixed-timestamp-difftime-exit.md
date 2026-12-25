---
id: code-analysis-reverse-anti-debug-fixed-timestamp-difftime-exit
title: 固定时间戳时间门：localtime64 改写 tm 为 2024-10-15 → _mktime64 → difftime64 与当前时间比较后 ExitProcess
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: fixed-timestamp-difftime-exit-gate
tags:
- windows
- anti-debug
- anti-vm
- timing
- difftime
- mktime
- loader
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1141
  verified_at: '2026-12-13T09:47:03+08:00'
  notes: 已对照原文及img06反汇编核对；修正tm_min/tm_hour由qword写一并清零、固定时间为2024-10-15 00:00:00；difftime方向按comisd+ja语义为当前时间晚于固定即退出；与既有时间种子卡机制不同
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-fixed-timestamp-difftime-exit/
draft: false
kb_aliases:
- difftime64 时间门
- mktime64 反虚拟机
- 固定日期退出检查
- 系统时间对比反调试
- 时间戳环境检查
---

## 一句话结论

加载器在解密载荷前先用 `time64`/`localtime64` 取当前本地时间，把 `struct tm` 的年份、月、日改写为 2024-10-15（`tm_year=0x7C`、`tm_mon=9`、`tm_mday=0x0F`），时/分/秒一并清 0（`mov qword [rsp+..+Tm.tm_min], rax` 以 `rax=0` 覆盖 tm_min 与相邻 tm_hour，另 `mov [Tm.tm_sec], eax`），`_mktime64` 归一化成固定时间戳，再以 `difftime64(固定时间戳, 当前时间)` 求差并与 0 做 `comisd`/`ja` 比较，命中即 `ExitProcess(1)` 而不是继续解密。原文把它归类为“时间对比反虚拟机对抗”；按截图的指令语义，当前系统时间晚于该固定时间戳时进入退出分支，因此它同时具备“失效日期/时间窗”门控的性质。动态分析时若样本在入口附近直接退出，应优先检查并 patch 这类比较。

## 原理

- **取时**：`time64(&Time)` 把当前 epoch 写入栈上 `Time`；`localtime64(&Time)` 换成 `struct tm`。
- **改写 tm**：汇编直接覆盖结构字段——`tm_year=0x7C`（1900+124=2024）、`tm_mon=9`（0 基，即 10 月）、`tm_mday=0x0F`（15 日）；`xor eax, eax` 后 `mov qword ptr [rsp+..+Tm.tm_min], rax` 把 tm_min 及相邻的 tm_hour 一并清 0，`mov [rsp+..+Tm.tm_sec], eax` 清秒，`tm_isdst=-1`。构造出的目标是“2024-10-15 00:00:00（本地时间）”。
- **归一化**：`_mktime64(&Tm)` 把该本地时间结构转换为 epoch 时间戳（会自动处理时区/夏令时），返回固定时间戳。
- **求差与比较**：`difftime64(time1, time2)` 返回 `time1 - time2`；此处 `time1` = `_mktime64` 返回的固定时间戳，`time2` = 当前时间（`time64` 写入的值）。随后 `xorps xmm1, xmm1`（置 0）、`comisd xmm1, xmm0`、`ja` 进入退出块：`ja` 条件为 `xmm1 > xmm0`，即 `0 > (固定 - 当前)`，等价于当前时间晚于固定时间戳。退出块执行 `mov ecx, 1; call ExitProcess`。
- **为什么有效**：`time64/localtime64/_mktime64/difftime64` 都是 CRT 正常 API，导入表看不出恶意；固定日期以立即数形式散落在指令里，没有明显字符串；对 VM/沙箱而言，系统时钟被固化、回拨或加速时，样本行为会改变（退出或继续），可用于规避依赖“时间可控”的分析环境。
- **语义边界**：截图仅覆盖该函数自身；`comisd` 的比较方向、结构体字段布局以反汇编为准。若分析中看到的退出条件与本文方向相反，以实测（断点观察 `xmm0` 符号）为准，不要只按“反虚拟机”的标签推断。

## 触发条件

- 在 Windows 上运行样本，系统本地时间与 2024-10-15 00:00:00（本地时间）的关系满足退出条件。
- 样本走到该时间门函数（通常在解密/加载前）；沙箱时钟被固化在错误日期或时间加速时最容易命中。
- 进程可正常调用 CRT 时间函数（无需特殊权限）。

## 利用步骤

以分析/绕过为主：

1. 在 `time64`、`localtime64`、`_mktime64`、`difftime64`、`ExitProcess` 下断，或在函数入口观察 `struct tm` 字段赋值（`mov [rsp+..], 7Ch/9/0F`）。
2. 确认固定时间戳（本例 2024-10-15 0 点）与 `comisd`/`ja` 的比较方向。
3. 将系统时间调到样本预期窗口，或在 `ja` 处改跳转/把 `ExitProcess` 参数改为 0 继续。
4. 继续跟踪后续 LZ4/解密/投放逻辑。

## PoC

无 PoC（原文为样本分析）。检测用的特征组合：

```asm
; CRT 时间门典型形态
call time64 / call _time64
call localtime64
mov  qword ptr [rsp+..+Tm.tm_year], 7Ch   ; 2024
mov  qword ptr [rsp+..+Tm.tm_min], rax   ; tm_min+tm_hour 一并清 0（rax=0）
mov  dword ptr [rsp+..+Tm.tm_mon], 9      ; 10 月
mov  dword ptr [rsp+..+Tm.tm_mday], 0Fh   ; 15 日
mov  dword ptr [rsp+..+Tm.tm_sec], eax    ; 秒清 0
call _mktime64
call difftime64
xorps xmm1, xmm1
comisd xmm1, xmm0
ja   exit_block
```

## 变体与关联

- [[code-analysis-reverse-anti-debug-memory-temp-file-time-seeded-vm-checks]]：用 `GetSystemTimeAsFileTime` 作 `srand` 种子派生阈值做时间种子检查；本卡是固定日期时间戳的 `mktime64`+`difftime64` 比较，机制不同。
- [[code-analysis-reverse-anti-debug-silverfox-installer-vm-detection]]：同族样本的 `GetTickCount64` 时间加速检测 + WMI 热区 + 磁盘容量组合；本卡为单独的时间门原语。
- [[code-analysis-reverse-anti-debug-delayed-conditional-trigger]]：Linux 侧按 uptime/时段/负载打分延迟执行；思路同属“时间相关环境门”，平台与 API 不同。
- 变体：`GetTickCount`/`GetTickCount64` 差值、`QueryPerformanceCounter`、`NtQuerySystemTime`、`GetSystemTimeAsFileTime` 与编译期时间戳比较；有的样本只做“未来/过去”单向判断，有的窗口化到具体日期区间。

## 检测与防御

- **静态**：搜索 `_mktime64`/`difftime64` 的导入与调用组合；查找对 `struct tm` 字段的立即数赋值（如 `7C`、`09`、`0F`）；时间戳常量出现在通常不做时间运算的加载器中。
- **动态**：在 `difftime64` 返回处查看 `xmm0` 符号；在 `ExitProcess` 下断观察退出码；对比调整系统时间前后的行为差异。
- **防御/分析**：沙箱保持与真实时间同步并记录样本的系统时间依赖；动态分析遇到“入口即退出”先检查时间门，patch 后再观察完整行为；EDR 可将“时间函数 + 立即数结构赋值 + ExitProcess”作为可疑组合上报。
