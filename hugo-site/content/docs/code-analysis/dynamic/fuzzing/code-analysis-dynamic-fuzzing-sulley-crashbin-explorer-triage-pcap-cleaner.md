---
id: code-analysis-dynamic-fuzzing-sulley-crashbin-explorer-triage-pcap-cleaner
title: Sulley crashbin 崩溃初筛：crashbin_explorer 按异常地址分组（[INVALID]:41414141 即 EIP 被 A 覆盖），-t 用例号 dump CONTEXT 看栈溢出类型（UNICODE 扩展名串覆盖栈），-g 生成崩溃路径图，pcap_cleaner 只留崩溃用例 PCAP
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: sulley-crashbin-explorer-crash-triage
tags:
- fuzzing
- sulley
- crash
- triage
- crashbin
- pcap
- windows
- seh
- exploitability
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1440
  verified_at: '2026-12-20T21:04:42+08:00'
  notes: 已对照原文核对：crashbin_explorer 分组输出（[6] INVALID:41414141 用例 42/109/156/164/170/198 等 11 组 19 崩溃）、-t 70 CONTEXT（EIP 0058002e、ESP 宽字符扩展名串、+00..+14、SEH 链）、-g .udg、pcap_cleaner 用法与原文一致。判定：崩溃初筛方法（按异常地址分组→CONTEXT→路径图→留崩溃 PCAP）可迁移，保留。
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-sulley-crashbin-explorer-triage-pcap-cleaner/
draft: false
kb_aliases:
- Sulley crashbin 崩溃归类
- crashbin_explorer.py
- 按异常地址分类崩溃
- EIP 0x41414141 可利用
- CONTEXT DUMP 栈溢出
- crash path graph udg
- pcap_cleaner
- 崩溃 PCAP 清理
---

## 一句话结论

Sulley 跑完 fuzz 后崩溃记录在 crashbin 里：`crashbin_explorer.py <xxx.crashbin>` 按异常地址/指令把崩溃分组列出（组内是用例号）；`-t <用例号>` dump 该用例的 CONTEXT（EIP/寄存器/ESP 栈/SEH unwind）——`[INVALID]:41414141` 这种组说明 EIP 被 0x41（'A'）覆盖显然可利用，用例 70 的栈上是 UNICODE 扩展名字符串说明是宽字符溢出；`-g <name>` 生成崩溃路径图（.udg）辅助定位根因；最后 `pcap_cleaner.py <xxx.crashbin> <pcaps目录>` 只保留崩溃用例的 PCAP。

## 原理

- **crashbin**：`process_monitor.py -c audits/<name>.crashbin -p <进程名>` 在目标进程崩溃时把异常信息按测试用例编号存入 crashbin 文件；crashbin_explorer.py 是配套的离线查看器。
- **按异常地址分组**：crashbin_explorer 读 crashbin，把同一异常地址（能反汇编出指令）或 `[INVALID]:<addr>`（无法反汇编）的崩溃归为一组；组头是 `[次数]` + 位置/指令 + `from thread N caused access violation`，下一行是用例号列表。
  - 例：`[6] [INVALID]:41414141 Unable to disassemble at 41414141 ...` 对应用例 42、109、156、164、170、198 —— EIP 被 0x41（'A'）填充覆盖，是典型的可控 EIP。
  - 其余组落在各 DLL 的具体指令（如 `Eng50.dll:... rep movsd`、`ntdll.dll:... push ...`），说明是库内读/写/串操作越界；`[INVALID]:0058002e` 组（用例 70）是 EIP 跳到 0x0058002e。
- **-t 看 CONTEXT**：`crashbin_explorer.py <crashbin> -t <用例号>` 输出 CONTEXT DUMP：EIP/EAX/EBX/ECX/EDX/EDI/ESI/EBP/ESP 与 ESP+00.. 的栈 dword、disasm around、SEH unwind 链。
  - 用例 70：ESP 0259d594 → `LA.XLT.......MPT.MSG.OFT.PPS.RT (stack)`，+00 0041004c、+04 0058002e、+08 0054004c、+0c 0056002e、+10 00530042、+14 004a002e —— 栈上是宽字符（UTF-16LE）形态的扩展名字符串（.XLT/.MPT/.MSG/.OFT/.PPS/.RT），EBX/ESI 指向 `A.....AAAAA (stack)`；原文判断这是 UNICODE 溢出（研究后认为也可能是 straight overflow）。
  - SEH unwind 列出返回链（如 StRpcSrv.dll → TmRpcSrv.dll → TmRpcSrv.dll → RPCRT4.dll → KERNEL32.dll），用于确认触发路径。
- **-g 画图**：`-g <name>` 把全部崩溃路径画成图存成 `<name>.udg`，用来判断多个 crash 是否同源、找根因。
- **pcap_cleaner**：`pcap_cleaner.py <xxx.crashbin> <path to pcaps>` 读 crashbin 里的崩溃用例号，把目录下非崩溃用例的 PCAP 删掉，只留可复现的流量。
- 原文该次 fuzz：221 个用例 → 19 个崩溃，归成 11 组（其中 `[INVALID]:41414141` 6 个）；发现的栈溢出已作为漏洞报告给厂商。

## 触发条件

- 用 Sulley（process_monitor.py）跑完网络 fuzz 并生成了 crashbin 文件。
- 目标崩溃能被调试器捕获（process_monitor 需以进程名 attach，具备相应权限）。

## 利用步骤

1. `./utils/crashbin_explorer.py audits/<name>.crashbin` 看分组：先挑 `[INVALID]:41414141` 这类 EIP 可控组、`[INVALID]:<可控地址>` 组和崩溃次数多的组。
2. `./utils/crashbin_explorer.py audits/<name>.crashbin -t <用例号>` dump CONTEXT：看 EIP/ESP/栈内容判断溢出类型（'A' 串 / UNICODE 串 / 指针覆盖）与 SEH 返回链。
3. `./utils/crashbin_explorer.py audits/<name>.crashbin -g <name>` 生成崩溃路径图（.udg）辅助根因分析。
4. `./utils/pcap_cleaner.py audits/<name>.crashbin audits/<name>` 清理非崩溃用例的 PCAP，只留可复现流量。
5. 对感兴趣的用例取存档 PCAP 做复现/调试（原文：可为给定测试用例提取已存档 PCAP）。

## PoC

原文命令与输出（目录名以占位符代替）：

```
$ ./utils/crashbin_explorer.py audits/5168_rpc.crashbin
[6] [INVALID]:41414141 Unable to disassemble at 41414141 from thread 568 caused access violation
42, 109, 156, 164, 170, 198,
[3] LogMaster.dll:63272106 push ebx from thread 568 caused access violation
53, 56, 151,
[1] ntdll.dll:77fbb267 push dword [ebp+0xc] from thread 568 caused access violation
195,
[1] Eng50.dll:6118954e rep movsd from thread 568 caused access violation
181,
[1] ntdll.dll:77facbbd push edi from thread 568 caused access violation
118,
[1] Eng50.dll:61187671 cmp word [eax],0x3b from thread 568 caused access violation
116,
[1] [INVALID]:0058002e Unable to disassemble at 0058002e from thread 568 caused access violation
70,
[2] Eng50.dll:611896d1 rep movsd from thread 568 caused access violation
152, 182,
[1] StRpcSrv.dll:6567603c push esi from thread 568 caused access violation
106,
[1] KERNEL32.dll:7c57993a cmp ax,[edi] from thread 568 caused access violation
165,
[1] Eng50.dll:61182415 mov edx,[edi+0x20c] from thread 568 caused access violation
```

```
$ ./utils/crashbin_explorer.py audits/5168_rpc.crashbin -t 70
[INVALID]:0058002e Unable to disassemble at 0058002e from thread 568 caused access violation
when attempting to read from 0x0058002e
CONTEXT DUMP
EIP: 0058002e Unable to disassemble at 0058002e
EAX: 00000001 ( 1) -> N/A
EBX: 0259e118 ( 39444760) -> A.....AAAAA (stack)
ECX: 00000000 ( 0) -> N/A
EDX: ffffffff (4294967295) -> N/A
EDI: 00000000 ( 0) -> N/A
ESI: 0259e33e ( 39445310) -> A.....AAAAA (stack)
EBP: 00000000 ( 0) -> N/A
ESP: 0259d594 ( 39441812) -> LA.XLT.......MPT.MSG.OFT.PPS.RT (stack)
+00: 0041004c ( 4259916) -> N/A
+04: 0058002e ( 5767214) -> N/A
+08: 0054004c ( 5505100) -> N/A
+0c: 0056002e ( 5636142) -> N/A
+10: 00530042 ( 5439554) -> N/A
+14: 004a002e ( 4849710) -> N/A
disasm around:
0x0058002e Unable to disassemble
SEH unwind:
0259fc58 -> StRpcSrv.dll:656784e3
0259fd70 -> TmRpcSrv.dll:65741820
0259fda8 -> TmRpcSrv.dll:65741820
0259ffdc -> RPCRT4.dll:77d87000
ffffffff -> KERNEL32.dll:7c5c216c
```

工具用法（原文）：

```
$ ./utils/crashbin_explorer.py
USAGE: crashbin_explorer.py <xxx.crashbin>
[-t|--test #] dump the crash synopsis for a specific test case number
[-g|--graph name] generate a graph of all crash paths, save to 'name'.udg

$ ./utils/pcap_cleaner.py
USAGE: pcap_cleaner.py <xxx.crashbin> <path to pcaps>
```

## 变体与关联

- 同文的请求建模/会话搭建（Sulley 对 DCE/RPC 端点构造 NDR 请求并跑出 crashbin）见 [[code-analysis-dynamic-fuzzing-sulley-dcerpc-ndr-request-dispatch-group]]。
- 其他崩溃分析/初筛卡：[[code-analysis-dynamic-fuzzing-afl-qemu-crash-triage-valgrind-invalid-write-aslr-off]]、[[code-analysis-dynamic-fuzzing-mutiny-radamsa-network-pcap-mutation-workflow]]（末包定位 + 单包复现）。
- 变体：crashbin_explorer 的 `-g` 输出 .udg 可用相关图形工具打开；同一「按异常地址/指令分组→CONTEXT→路径图→留崩溃 PCAP」流程也适用于其他把崩溃按用例编号归档的 fuzzer。

## 检测与防御

- 本卡是 fuzzing 崩溃初筛方法卡（漏洞挖掘流程的一步），不是攻击手法；原文中 `[INVALID]:41414141` 等 crash 只是可被利用的候选，原文未给出完整利用链。
- 防御方视角：被 fuzz 打崩的通常是缺少长度校验的解析代码（栈溢出），应做边界校验与安全编译选项，并对异常长字符串/畸形 RPC 请求做检测。
- 工程注意：崩溃归类只能作为线索，是否可利用还需 CONTEXT/栈内容/SEH 链人工确认；及时用 pcap_cleaner 缩减存档、保留崩溃用例流量以便复现。
