---
id: code-analysis-dynamic-debugging-office-overflow-behavior-api-bp-return-addr-memory-write-bp
title: 未知 Office 溢出样本按行为动态定位：对执行释放 PE 的 API 下断见返回地址落在栈上，栈上找返回地址断回 mso，再对返回地址下内存写断点定位拷贝指令与 ecx 文档长度（栈帧 14h + jmp esp 7ffa4512）
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: office-overflow-sample-behavior-api-bp-return-address-memory-write-bp
tags:
- reverse
- windows
- windbg
- debugging
- stack-overflow
- memory-breakpoint
- return-address
- shellcode
- jmp-esp
- mso-dll
- cve-2010-3333
cve:
- CVE-2010-3333
severity: info
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1514
  verified_at: '2026-12-22T07:54:41+08:00'
  notes: 已对照原文核对（12张外链图未下载，不依赖图中独有细节）：样本在临时目录释放PE并执行→对执行程序的API下断→第一参数为文件路径、返回地址为栈地址→栈址见三个909090 nop 与获取PEB的shellcode→栈上向上找返回地址下断断回 mso 3107f609→IDA 定位 30F4cc5d 函数返回时 jmp esp→对返回地址下内存写断点定位覆盖它的拷贝指令、复制长度 ecx 对应文档字段（其后即跳转地址与shellcode）、栈帧 14h、XP 经典 jmp esp 地址 7ffa4512 均与原文一致；原文未给 API 名，卡内如实说明；cve 列 CVE-2010-3333，未设 affected_versions（原文影响范围由既有 CVE-2010-3333 利用链卡承载）；dedup_review 成立（与成功弹 WinExec 样本回溯卡入口/模块/内存写断点落点不同）；PoC 未本机执行
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-office-overflow-behavior-api-bp-return-addr-memory-write-bp/
draft: false
kb_aliases:
- 行为入口 溢出样本 动态定位
- 释放 PE 执行 API 断点
- 返回地址 栈地址 判断栈溢出
- 返回地址 内存写断点 定位拷贝
- 栈上找返回地址 断回 mso
- CVE-2010-3333 样本动态调试
- 30F4cc5d 14h 栈帧
- 7ffa4512 jmp esp
---

## 一句话结论

拿到一个行为是“在临时目录释放 PE 并执行”的 Office 样本时，先对执行该 PE 的 API 下断：命中后看到返回地址是栈地址而非代码段地址，即说明栈上的返回地址已被溢出数据覆盖、执行流返回到栈上 shellcode；回到那个栈地址可见 nop 滑板与 PEB 解析 shellcode，再在栈上向上找保存的返回地址逐个下断，可断回漏洞模块 mso（3107f609）并在 IDA 里定位到函数 30F4cc5d（返回时经 `jmp esp` 进入 shellcode）；最后对该返回地址下内存写断点，断在覆盖它的拷贝指令上，再顺着复制长度 ecx 反查文档中对应字段——该函数栈帧只有 14h 字节，长度与内容都受控即可完成覆盖，样本直接用 XP 经典 `jmp esp` 地址 7ffa4512 跳进 shellcode。

## 原理

- **行为入口选断点**：先只看样本行为——在临时文件夹释放一个 PE 文件并执行它；据此对“执行程序”的 API 下断（原文截图未落盘，文字描述为下执行程序的断点），命中时第一个参数是执行的文件路径，而该 API 的返回地址是栈地址——正常返回地址应指向代码段，落在栈上说明栈上返回地址被覆盖并“返回到栈上”。
- **回到返回地址即见 shellcode**：回到该栈地址看到执行的 shellcode（原文显示开头为三个 909090 的 nop，随后是获取 PEB 的代码），确认是栈溢出（ret2stack）；该地址以下都被溢出数据覆盖，因此在这个地址附近往栈上找保存的返回地址。
- **栈上找返回地址断回漏洞模块**：把候选返回地址下断，命中后成功断到 mso 模块的 3107f609；动态调试确认是 mso 中某个函数返回后执行了经典的 `jmp esp` 进入 shellcode；将该模块放入 IDA 对照，定位到函数 30F4cc5d。
- **对返回地址下内存写断点，反查拷贝指令与长度来源**：在返回地址上下内存写断点（盯的是返回地址而不是 shellcode 地址），命中时停在哪条指令，就是它覆盖了返回地址——最终定位到拷贝（复制）指令；复制长度主要由 ecx 控制，再在文档里找 ecx 对应数据的位置（原文在样本图示的框内），其后紧跟跳转地址和 shellcode。
- **栈帧只有 14h**：该函数在栈上仅开辟 14h 字节局部空间，紧邻保存的返回地址，复制长度可控且复制内容可控即可覆盖返回地址。
- **利用端**：样本未考虑 ASLR 与 DEP，直接用 XP 下经典的 `jmp esp` 地址 7ffa4512 把 EIP 控制为 esp 来执行 shellcode。

## 触发条件

- 面向文档解析类栈溢出样本的动态回溯（原文为 Office 2003 环境打开样本文档），样本运行时会释放并执行一个 PE，或存在可下断的“执行程序”类 API。
- 使用支持内存/硬件断点的调试器（原文为 WinDbg 类操作）并配合 IDA 静态对照；x86 硬件数据断点数量有限（DR0–DR3）。
- 样本已成功触发溢出并执行 shellcode（返回地址确被覆盖）时该法可见效；样本不执行或仅崩溃时改用崩溃回溯法。

## 利用步骤

1. 先观察样本行为：看到它在临时目录释放 PE 并执行 → 在“执行该 PE 的” API 下断，重放样本。
2. 断下后看返回地址：第一个参数是执行文件路径，返回地址是栈地址 → 回到这个栈地址，看到 909090 nop 开头、获取 PEB 的 shellcode → 判定栈溢出、控制流落在栈上。
3. 从 shellcode 地址在栈上向上找保存的返回地址（候选），逐个下断重放 → 断到 mso 模块 3107f609。
4. 在 IDA 打开 mso 模块，结合动态断点定位对应函数 30F4cc5d（返回后跳到 `jmp esp` 执行 shellcode）。
5. 在该返回地址上下内存写断点，命中时看覆盖返回地址的拷贝指令；看复制长度寄存器 ecx，在文档中定位 ecx 对应的字段（字段之后即跳转地址与 shellcode）。
6. 核对栈帧：该函数栈上只开辟 14h 字节 → 长度可控 + 内容可控即可覆盖返回地址。
7. 利用端：在无 ASLR/DEP 的 XP 环境用经典 `jmp esp` 地址 7ffa4512 覆盖返回地址，EIP=esp 进入 shellcode。

## PoC

原文的关键地址与数据关系（地址为原文环境样例）：

```text
执行释放 PE 的 API 断点命中
  → 返回地址 = 栈地址（去该地址）
  → 栈上 909090 ... PEB 解析 shellcode
  → 栈上向上找返回地址，下断 → 命中 mso 3107f609
  → IDA 函数 30F4cc5d：函数返回后 jmp esp
  → 对返回地址下内存写断点 → 断在拷贝指令
  → 复制长度 ecx ← 文档数据中的字段位置
  → 栈帧大小 14h；利用用 jmp esp 7ffa4512 覆盖返回地址
```

栈帧与溢出示意：

```text
sub esp, 14h 等局部变量（14h 字节）| saved EBP | saved RET (被拷贝覆盖 → jmp esp 7ffa4512) | ... | shellcode
```

## 变体与关联

- 关联 [[binary-pwn-stack-cve-2010-3333-mso-pfragments-rtf-overflow]]、[[binary-pwn-stack-cve-2010-3333-qmemcpy-length-retn14-seh-variant]]：CVE-2010-3333 的根因与两种利用布局（pFragments RTF 溢出、qmemcpy 长度 retn 0x14）见这两张卡；本卡只提炼“从样本行为出发的动态调试定位法”。
- 关联 [[code-analysis-dynamic-debugging-windbg-crash-stack-backtrace-dynamic-dll-overflow-locate]]：那张从崩溃（EIP 被覆盖）现场用栈转储 + 反汇编 + 模块加载断点回溯函数；本卡从“样本释放并执行 PE”的行为和 API 断点切入，未崩溃也能回溯。
- 关联 [[code-analysis-dynamic-debugging-winexec-bp-stack-return-memory-write-bp-overflow-locate]]：那张针对成功弹计算器的 Office 溢出样本，用 WinExec 断点看栈返回地址、对栈上 shellcode 下内存写断点 + 模块加载断点断到拷贝；本卡用释放 PE 执行 API 看到栈返回地址，先在栈上找返回地址断回 mso 并 IDA 定位函数，再对返回地址下内存写断点反查拷贝指令与 ecx 文档来源——入口断点与内存写断点的落点不同。
- 变体：没有“释放 PE 执行”行为时，可按样本调用的其它 API（如 WinExec）或系统断点切入；看不到源码时还可用 VirtualAlloc 断点配合内存访问断点反推长度写入路径。
- 边界：利用地址（7ffa4512）依赖 XP 无 ASLR/DEP 环境；栈上返回地址候选较多时需逐个下断筛选；外链截图未落盘，具体 API 名与栈上候选返回地址地址以原文为准。

## 检测与防御

- 分析侧：API 断点命中后先看返回地址是否落在栈上（代码段外的栈地址是栈溢出/ret2stack 的强特征）；在栈上找返回地址时优先找指向已加载模块代码段的地址；对返回地址下内存写断点比在 shellcode 地址上下断更直接地指向覆盖它的拷贝指令。
- 防御侧：文档解析类溢出（如 CVE-2010-3333/MS10-087）打补丁或升级；启用 ASLR/DEP 提高 ret2stack（jmp esp + 栈上 shellcode）利用门槛；对 WINWORD.EXE 等文档进程异常调用释放的 PE、栈上执行 shellcode 的行为做监控/沙箱检测。
- 隔离：样本会真实释放并执行 PE/shellcode，必须在隔离虚拟机或沙箱中分析。
