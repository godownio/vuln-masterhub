---
id: code-analysis-dynamic-fuzzing-afl-qemu-crash-triage-valgrind-invalid-write-aslr-off
title: AFL QEMU fuzz 产物的 crash 分流与定位：按调用栈去重 + Valgrind 只留 Invalid write + 关 ASLR（kernel.randomize_va_space=0）按库基址算偏移再用泄露源码符号化
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: afl-qemu-crash-triage-callstack-valgrind-invalid-write-aslr-off
tags:
- afl
- fuzzing
- triage
- crash-dedup
- valgrind
- aslr
- reverse-engineering
- closed-source
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:22:03+08:00'
  notes: 已对照原文核对：调用栈去重、Valgrind 逐样例跑并 grep Invalid write、kernel.randomize_va_space=0 关 ASLR 后记录库基址换算偏移、按泄露源码/types.h 符号化、Linux 服务器与 Windows 客户端双端复现，均与原文一致；PoC 命令序列与原文逐字一致（triage.sh/valgrind.sh 内容原文未贴，卡内已注明）；未运行
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-afl-qemu-crash-triage-valgrind-invalid-write-aslr-off/
draft: false
kb_aliases:
- crash 分流
- Valgrind Invalid write 过滤
- 调用栈去重
- 关 ASLR 定位崩溃
- kernel.randomize_va_space=0
- fuzz crash 根因定位
---

## 一句话结论

QEMU/黑盒 fuzz 会在 `out/crashes/` 攒下成百上千个样例，其中大量是同一根因或“无趣”的越界读：先用 core 的调用栈去重，再用 Valgrind 逐样例跑并 `grep 'Invalid write'` 只保留写崩溃，然后关掉 ASLR（`kernel.randomize_va_space=0`）让同一崩溃位置可复现唯一，记录各模块基址把崩溃地址换算成“库+偏移”，最后配合泄露源码/符号（及自建类型头）逆出函数与根因。

## 原理

- **为什么要分流**：QEMU 模式只看基本块边覆盖，AFL 的 unique crash 只按粗粒度信号/位置区分，同一 bug 的不同变体会重复统计（原文长期实例 21 天：1490 unique crashes、6.92M total crashes），且很多 crash 是越界读等“没什么意思”的 bug；先按调用栈去重 + 按崩溃性质分类，才有人工分析的预算。
- **调用栈去重**：让系统对每个 crash 落 core，取崩溃线程的调用栈（函数返回地址序列）作为签名聚类——同一栈即同一 bug。
- **Valgrind 过滤**：对每个（去重后的）样例单独跑 Valgrind memcheck，把 `Invalid write` 与 `Invalid read` 等分开；写越界通常意味着能破坏内存/数据，值得优先分析；`egrep 'Invalid write' -A1 valgrind/*` 取出“at 0x…”的访问地址。
- **关 ASLR 的意义**：开 ASLR 时每次运行库基址随机，崩溃地址无法直接比较；`sysctl -w kernel.randomize_va_space=0` 后同一输入每次落在同一地址，崩溃位置唯一，可按地址去重/对照。
- **库+偏移换算**：Valgrind/调试器显示的地址是“基址+偏移”，手工记下各库基址（原文），`偏移 = 地址 - 基址`，即可确定落在哪个 `.so` 的哪个偏移，之后在 IDA 里按该偏移看代码。
- **符号化逆向**：泄露的 Source 引擎 2007 源码与本目标代码前后相近，可对照还原函数；再从泄露源码带出结构体/枚举类型（如 `types.h`）批量给 BSP 解析代码标符号，加速逐个根因分析。
- **跨端验证**：每个 PoC 都在 Linux 服务器与 Windows 客户端验证——共享代码的 bug 两端都能触发；只在一端复现不算闭环。

## 触发条件

- 已有 fuzz 产物（crash 样例、core 或可复现输入）与目标二进制。
- 能在本机跑 Valgrind、能改 ASLR sysctl（root）、有调试器。
- 目标共享代码有可对照的泄露源码/公开头文件（加速符号化，非必须）。

## 利用步骤

1. 收集 crash 样例；在关闭 ASLR 的环境复跑，落 core，按调用栈去重。
2. `triage.sh` 跑 Valgrind（memcheck）逐样例；用 `egrep 'Invalid write' -A1 valgrind/* | egrep at | perl ...` 提取写越界地址列表。
3. 记录各模块基址，把地址换算为“库+偏移”，与源码/反汇编对照。
4. 对照泄露源码与类型头符号化解析代码，逆出根因函数。
5. 在另一平台（Windows 客户端或 Linux 服务器）复现同一 PoC，确认共享代码同 bug。

## PoC

```bash
$ sudo sysctl -w kernel.randomize_va_space=0
$ cd /path/to/bspfuzz/triage
$ ./triage.sh
$ ./valgrind.sh
$ egrep 'Invalid write' -A1 valgrind/* | egrep at | perl -n -e '/.*at (0x[^:]+)/ && print "$1\n";'
```

（`triage.sh` / `valgrind.sh` 为作者脚本，原文未贴内容；上例为原文给出的完整命令序列。）

## 变体与关联

- 产出这批 crash 的 fuzz 方法：[[code-analysis-dynamic-fuzzing-afl-qemu-wrapper-source-bsp-map-loader-forkserver-entrypoint]]。
- 示例根因：[[code-analysis-vuln-discovery-pattern-source-engine-bsp-displacement-numdisplacements-heap-overflow]]。
- 相关：[[code-analysis-dynamic-fuzzing-afl-stdin-qemu-modes-ui-metrics]]（面板指标判读）、[[code-analysis-dynamic-fuzzing-winafl-afl-tmin-windows-crasher-minimize]]（crasher 最小化）、[[code-analysis-dynamic-fuzzing-homebrew-breakpoint-coverage-fuzzer]]（crash_ip-base 去重）。
- 变体：无 core 时用 gdb/ptrace 抓崩溃栈；Valgrind 慢，可用 ASan 构建的 harness 替代；有符号时直接按符号名聚类。

## 检测与防御

- 这是漏洞研究侧的分流方法。研发/防守视角的启示：release 构建也应保留边界/一致性检查与 ASan 回归；对崩溃上报做调用栈聚类、按读写性质分级可更快发现真问题；开启 ASLR 会让攻击者（和 fuzzer）更难固定地址，但不阻止 fuzz 分流（fuzzer 自己关 ASLR）。
- 局限：Valgrind 跑 QEMU 模式目标很慢；关 ASLR 只影响分析机；调用栈被破坏的崩溃去重可能失效，需人工归类。
