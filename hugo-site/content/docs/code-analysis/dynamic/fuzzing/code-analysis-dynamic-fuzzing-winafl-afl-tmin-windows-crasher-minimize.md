---
id: code-analysis-dynamic-fuzzing-winafl-afl-tmin-windows-crasher-minimize
title: WinAFL 版 afl-tmin 最小化 Windows 崩溃样本：-D 指定 DynamoRIO、-- 后接 -covtype edge -coverage_module GDI32.dll -target_method fuzzit -nargs 2 -- harness.exe @@，508 字节压到 338 字节只留关键字节
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: winafl-afl-tmin-dynamorio-crash-crasher-minimize
tags:
- fuzzing
- afl
- winafl
- afl-tmin
- crash-minimization
- dynamorio
- windows
- coverage-guided
- gdi
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1416
  verified_at: '2026-12-20T09:17:18+08:00'
  notes: 已对照原文及图2/图3/图9核对：afl-tmin 命令（-D C:\DRIO\bin32、-i/-o、-- 后 -covtype edge -coverage_module GDI32.dll -target_method fuzzit -nargs 2 -- GdiRefactor.exe @@）、各阶段统计（508→338、33.46%、502 execs）、crasher_MIN 中 0x30 填充与保留字节均一致。修正：作者原卡写保留字节在偏移 0x34/0x50，对照图9 HxD 实际为 0x3C 的 42 00 00 00 与 0x58 的 66 00 00 00，已改（并同步 staging draft）。本卡为工具工作流；原文上篇未给最终漏洞结论，未建漏洞卡合理。
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-winafl-afl-tmin-windows-crasher-minimize/
draft: false
kb_aliases:
- WinAFL afl-tmin 最小化
- afl-tmin 崩溃样本最小化
- crasher 最小化
- winafl crash minimize
- afl-tmin crash mode
- Windows 崩溃样本最小化
---

## 一句话结论

WinAFL 在闭源 Windows 目标上 fuzz 出崩溃后，用其自带的 `afl-tmin.exe` 在 crash 模式下做覆盖率引导的最小化：`afl-tmin.exe -D <DynamoRIO bin32> -i crasher_84.wmf -o crasher_MIN.wmf -- -covtype edge -coverage_module GDI32.dll -target_method fuzzit -nargs 2 -- harness.exe @@`（`--` 前为 afl-tmin 参数，`--` 后为 WinAFL 目标运行参数）；工具按“块归一化 → 删数据块 → 符号最小化 → 字符最小化”逐级把无关字节替换成 `0x30`，把 508 字节的 WMF crasher 压到 338 字节（−33.46%，共 502 次执行），只留下触发崩溃的关键字节，便于后续 TTD/调试对照定位字段。

## 原理

- **afl-tmin 的最小化判据**：以“同一输入经目标处理后是否仍以崩溃信号退出”为准做 delta-debugging 式削减。分阶段：Stage #0 一次性块归一化（把连续字节替换成统一值，本文 384 字节被替换）；Stage #1 按块长 32/16/8/4/2/1 逐级删除数据块（170 字节被删）；Stage #2 符号最小化（按被替换位置出现的 23 个 code point 尝试把字节换成更简单符号，8 个符号/10 字节被替换）；Stage #3 字符最小化（11 字节被替换）；多轮 Pass 直到不能再删（Pass #2 删块 0 字节）。`--` 前的 `-i`/`-o` 是输入/输出文件，`-D` 指向 WinAFL 动态插桩所用的 DynamoRIO 运行库目录（本例 32 位 `C:\DRIO\bin32`）。
- **`--` 后的 WinAFL 目标参数**：`-covtype edge` 用边覆盖（而非基本块）统计；`-coverage_module GDI32.dll` 只对目标模块插桩；`-target_method fuzzit` 从 harness 的目标函数（这里叫 fuzzit）开始统计覆盖；`-nargs 2` 指定该目标函数的参数个数；`-- GdiRefactor.exe @@` 是真正运行的目标程序，`@@` 由工具替换为输入文件路径。最小化过程中覆盖率判据让工具只保留“仍走到崩溃路径”的字节。
- **为什么有效**：fuzzer 原始 crasher 常混杂大量无关/随机字节；最小化后文件几乎全被填成 `0x30`（字符 `0`），仅少数关键字节保留（本例记录头 `D7 CD C6 9A`、偏移 0x3C 的 `42 00 00 00`、0x58 的 `66 00 00 00` 等）。对照 hex diff 即可看出哪些字段是崩溃所必需，进而推断用户可控字段与解析路径，并让 TTD 录制、调试观察更清晰。
- **统计含义**：`File size reduced by : 33.46% (to 338 bytes)`、`Characters simplified : 119.82%`、`Number of execs done : 502`、`Fruitless execs : path=377 crash=0 hang=0`——502 次执行完成整个最小化；“崩溃”指以信号退出（`Program exits with a signal, minimizing in crash mode`）。
- **局限**：最小化只保证“仍能崩溃”，不保证每次执行命中同一崩溃地址/同一路径（可能换到另一条崩溃）；对不产生信号崩溃的缺陷（hang、信息泄漏）不适用；0x30 填充字节不一定完全无关，只是“在该值下仍崩”。

## 触发条件

- Windows 上有可稳定复现崩溃的输入文件（来自 WinAFL/其他 fuzzer）和一个以文件路径为参数的 harness（本例 `GdiRefactor.exe @@`）。
- 已安装 WinAFL（含 WinAFL 改版的 `afl-tmin.exe` 及与目标同位数（32/64 位）的 DynamoRIO）；32 位目标用 32 位目录（`C:\DRIO\bin32`）。
- 目标由文件输入驱动，且 harness 能让崩溃进程以信号退出（crash mode）。
- 可选：保留未最小化的原 crasher，用于 hex 对比。

## 利用步骤

1. 准备未最小化 crasher（本例 508 字节 `crasher_84.wmf`）与 harness 命令行（`GdiRefactor.exe @@`）。
2. 在 cmd 中运行（`--` 前 afl-tmin 参数，`--` 后 WinAFL 目标参数与目标程序）：
   `afl-tmin.exe -D C:\DRIO\bin32 -i C:\Users\symeon\Desktop\GDI\crasher_84.wmf -o C:\Users\symeon\Desktop\GDI\crasher_MIN.wmf -- -covtype edge -coverage_module GDI32.dll -target_method fuzzit -nargs 2 -- C:\Users\symeon\Desktop\GDI\GdiRefactor.exe @@`
3. 观察阶段输出：dry run（`mem limit = 0 MB, timeout = 1000 ms`）→ `Program exits with a signal, minimizing in crash mode` → Stage #0 块归一化（384 bytes replaced）→ Stage #1 删块（170 bytes deleted）→ Stage #2 符号最小化（8 symbols / 10 bytes replaced）→ Stage #3 字符最小化（11 bytes replaced）→ Pass #2 0 bytes deleted。
4. 看统计并确认输出：`File size reduced by : 33.46% (to 338 bytes)`、`Characters simplified : 119.82%`、`Number of execs done : 502`、`Fruitless execs : path=377 crash=0 hang=0`，输出到 `crasher_MIN.wmf`。
5. 用 hex editor（如 HxD 的 Compare）对比原始/最小化文件：被填成 0x30 的是无关字节，保留的关键字节即崩溃依赖字段（WMF 的记录字段/位图头等）。
6. 带着最小化样本进入根因分析（如 WinDbg Preview TTD 录制回放、查看 StretchDIBits 参数等），也可先核对崩溃地址是否与原 crasher 一致。

## PoC

```text
afl-tmin.exe -D C:\DRIO\bin32 -i C:\Users\symeon\Desktop\GDI\crasher_84.wmf -o C:\Users\symeon\Desktop\GDI\crasher_MIN.wmf -- -covtype edge -coverage_module GDI32.dll -target_method fuzzit -nargs 2 -- C:\Users\symeon\Desktop\GDI\GdiRefactor.exe @@
```

```text
[+] Read 508 bytes from 'C:\Users\symeon\Desktop\GDI\crasher_84.wmf'.
[*] Performing dry run (mem limit = 0 MB, timeout = 1000 ms)...
[+] Program exits with a signal, minimizing in crash mode.
[*] Stage #0: One-time block normalization...
[+] Block normalization complete, 384 bytes replaced.
[*] Stage #1: Removing blocks of data...
   Block length = 32, remaining size = 508
   ...
   Block length = 1, remaining size = 338
[+] Block removal complete, 170 bytes deleted.
[*] Stage #2: Minimizing symbols (23 code points)...
[+] Symbol minimization finished, 8 symbols (10 bytes) replaced.
[*] Stage #3: Character minimization...
[+] Character minimization done, 11 bytes replaced.
[*] Pass #2: ...
[+] Block removal complete, 0 bytes deleted.
   File size reduced by : 33.46% (to 338 bytes)
   Characters simplified : 119.82%
   Number of execs done   : 502
        Fruitless execs   : path=377 crash=0 hang=0
[+] Writing output to 'C:\Users\symeon\Desktop\GDI\crasher_MIN.wmf'...
[+] We're done here. Have a nice day!
```

```text
# 最小化后文件特征（示意）：开头保留记录头字节（如 D7 CD C6 9A），其余大量字节被替换成 0x30，
# 仅少数关键字段保持原值（截图中可见 0x42、0x66 等字段与记录头），供 hex 对比定位触发字段
```

## 变体与关联

- 关联：[[code-analysis-dynamic-fuzzing-afl-stdin-qemu-modes-ui-metrics]]（AFL 入门与面板指标，提到 `afl-tmin`/`afl-cmin` 的语料工程定位）、[[code-analysis-dynamic-fuzzing-corpus-distillation-static-int3-debugger-amortized-coverage]]（DynamoRIO 开销与语料蒸馏）、[[code-analysis-dynamic-debugging-windbg-preview-ttd-replay-call-args-root-cause]]（最小化后用 WinDbg Preview TTD 回放定位根因）、[[code-analysis-dynamic-fuzzing-libfuzzer-cpp-harness-crash-repro]]（有源码/ASan 目标可换 libFuzzer `-minimize_crash=1`）、[[code-analysis-dynamic-fuzzing-go-native-fuzz-cve-repro]]。
- 变体：有源码插桩目标用 AFL 原生 `afl-tmin`（无 `-D`/winafl 额外参数）或 libFuzzer/Go 自带最小化；`afl-cmin` 用于精简语料而非单个 crasher；WinAFL 用硬件断点/Intel PT 等其他插桩模式时 `--` 后参数形态不同；64 位目标换 `-D <DynamoRIO bin64>` 与 64 位 harness。
- 边界：最小化只保证“仍崩溃”，可能换到另一条崩溃路径（需比对崩溃地址/信号）；不适用于非信号崩溃类缺陷；0x30 填充字节不等于完全无关。

## 检测与防御

- 分析与防守：最小化 + hex diff 用来确认触发漏洞的关键字段（WMF 记录头/位图头等），这些字段正是解析函数需要做边界校验的地方（如 `bmiHeader.biSize` 校验、DIB 参数范围、记录长度）；fuzz 修复后可用同一 crasher 回归。
- 防御：对 WMF/EMF 等旧格式启用攻击面减少或限制不受信任文件解析；用模糊测试持续回归已知崩溃点；及时打补丁。
- 注意：fuzzing/最小化应在隔离虚拟机或受控环境进行，crasher 是不可信文件，不要在主工作机直接用查看器打开。
