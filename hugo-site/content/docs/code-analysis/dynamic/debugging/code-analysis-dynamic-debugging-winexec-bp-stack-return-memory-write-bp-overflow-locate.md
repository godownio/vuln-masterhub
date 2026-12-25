---
id: code-analysis-dynamic-debugging-winexec-bp-stack-return-memory-write-bp-overflow-locate
title: 成功弹 Shell 的 Office 溢出样本动态回溯：bp WinExec 命中后看返回地址落在栈上（kb），对栈上 shellcode 下内存写断点（ba w4 需 4 字节对齐，地址 -1 修正）+ 动态模块加载断点断到拷贝点，回 IDA 确认 >=8 的判断失误
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: winexec-bp-stack-return-memory-write-bp-overflow-locate
tags:
- reverse
- windows
- windbg
- debugging
- stack-overflow
- memory-breakpoint
- breakpoint-alignment
- shellcode
- cve-2012-0158
cve:
- CVE-2012-0158
severity: info
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1514
  verified_at: '2026-12-22T07:53:11+08:00'
  notes: 已对照原文与21张本地图逐张核对：弹计算器(bp WinExec)→kb 返回地址 00127d86 为栈地址、下层 MSCOMCTL!DllGetClassObject+0x41cc6；栈上 00127bed PEB 遍历 shellcode；ba w4 00127bed 报 Data breakpoint must be aligned、改 00127bec；bl 含 WinExec 与 00127bec w4；sxe ld:MSCOMCTL.OCX 后 bp 275C87CB、命中 eax=00008282 rep movsd；IDA sub_275C89C7 栈 14h→var_14/dwBytes(-0Ch)/var_8、overflow_fun 0xCu 再 dwBytes、v5==0x6A626F43 且 dwBytes>=8；内存 00127b10 Cobj+8282；RTF objdata OLE 解析均与原文及图一致；dedup_review 成立（与崩溃回溯卡入口不同；与另一篇按行为 API 断点回溯卡入口/模块/内存写断点落点不同）；PoC 未本机执行
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-winexec-bp-stack-return-memory-write-bp-overflow-locate/
draft: false
kb_aliases:
- WinExec 断点 栈返回地址
- 内存写断点定位 shellcode 写入
- ba w4 对齐
- Data breakpoint must be aligned
- 动态模块加载断点 sxe ld
- 成功利用样本溢出回溯
- stack 剩余 8 字节 >=8 判断失误
---

## 一句话结论

样本不崩溃、而是成功弹出计算器（调用 WinExec）时，仍可动态回溯到溢出点：在 WinExec 下断，命中后 `kb` 看到返回地址是栈地址（说明栈被覆盖并返回到栈上 shellcode）；对栈上 shellcode 起始地址下内存写断点（WinDbg `ba w4` 要求 4 字节对齐，报 “Data breakpoint must be aligned” 时把地址减一到对齐地址），再对尚未加载的漏洞模块下加载断点（`sxe ld:MSCOMCTL.OCX`），在拷贝写入处断下确认正在拷贝 shellcode；回到拷贝函数看到栈只分配 0x14 字节、先拷 12 字节只剩 8 字节、第二次按文件长度（样本 0x8282）拷入，对照 IDA 伪代码确认根因是把剩余空间判断写成了 `>= 8`。

## 原理

- **成功利用的样本也能回溯**：样本调用 WinExec 弹计算器并不代表没发生栈破坏；把断点下在 WinExec 上，命中后 `kb` 看栈：WinExec 的返回地址（00127ab8 帧的 RetAddr 00127d86）是栈地址——正常返回地址应指向代码段，落在栈上说明返回地址被栈上数据覆盖并“返回到栈上”；再往下的帧里还能看到 MSCOMCTL!DllGetClassObject+0x41cc6 等模块地址。返回的栈地址附近就是注入的 shellcode（如 00127bed 处的 PEB 遍历代码）。
- **内存写断点抓“谁把 shellcode 写进栈”**：对栈上 shellcode 地址下数据写入断点（`ba w4 <addr>`）。x86 的数据断点由 DR0–DR3 硬件断点实现，地址必须按断点宽度对齐；对 00127bed 直接下断会报 `Data breakpoint must be aligned` / `Syntax error`，把地址减 1 到 00127bec 即可（原文做法）。
- **动态加载模块要先等加载**：MSCOMCTL.OCX 在 Office 打开文档时才被加载，进程启动时不在内存，直接对模块内地址下断不会命中；需下模块加载断点（`sxe ld:MSCOMCTL.OCX`），模块加载后再在拷贝地址下断（如 `bp 275C87CB`）。
- **两条断点联用**：栈地址上的内存写断点命中会非常频繁，原文又加了一个执行断点（WinExec），一直按 F5 到弹计算器，看断点记录窗口里排在 WinExec 之前最近命中过的“拷贝”断点，据此定位拷贝地址；MSCOMCTL 加载后对该地址下断，数次 F5 后看到正在拷贝 shellcode，确认溢出发生在这里。
- **回到函数看栈布局与根因**：拷贝函数 sub_275C89C7（IDA，入口 `push ebp/mov ebp,esp/sub esp,14h`）局部变量 v5 在 [ebp-14h]、dwBytes 在 [ebp-0Ch]、v7 在 [ebp-8h]。第一次 `overflow_fun(&v5, bstrString, 0xCu)` 拷 12 字节，此时栈上只剩 8 字节；随后 `if (v5 == 0x6A626F43 /* 'Cobj' */ && dwBytes >= 8)` 就调用 `overflow_fun(&v7, v2, dwBytes)` 按文件给出的 dwBytes 拷贝——判断写成“>= 8”而不是“剩余空间足够”，样本 dwBytes=0x8282（> 8），第二次拷贝直接溢出覆盖栈。
- **动态值与静态对证**：动态断在 `cmp dword ptr [ebp-0Ch], 8`，[ebp-0Ch]=00008282（内存 00127b08 处 `43 6f 62 6a`（Cobj）后紧跟 `82 82 00 00`），与 IDA 伪代码里的 dwBytes 对应。
- **样本载体**：样本是 RTF，内含 objdata 对象（OLE 对象，解析出 OLEStream/FAT/MiniFAT/DirectoryEntries）；把 objdata 提取为 OLE 后可在十六进制视图看到 `Cobj`、长度字段与注入的 shellcode。

## 触发条件

- 有可运行的漏洞样本（原文：Windows XP SP3 + Office 2003，CVE-2012-0158 的 RTF 样本，调用 WinExec 弹计算器），并能确定一个被样本调用的 API（WinExec）作为断点。
- 使用 WinDbg（或支持硬件断点的调试器）；漏洞模块是随文档加载的 DLL（MSCOMCTL.OCX）。
- 样本会真实执行其 shellcode（弹计算器），应在隔离环境调试。

## 利用步骤

1. 运行样本，看到计算器弹出，确认利用成功、控制流可被劫持。
2. WinDbg 中 `bp WinExec`，重放样本到断点命中。
3. `kb` 看调用栈：WinExec 的 RetAddr 是栈地址（如 00127d86）；继续看下层帧见 MSCOMCTL!DllGetClassObject+0x41cc6 等；转到返回的栈地址（如 00127bed）看到 shellcode。
4. 对栈上 shellcode 下内存写断点：`ba w4 00127bed` 报 `Data breakpoint must be aligned` 时改用对齐地址 `ba w4 00127bec`；再在 WinExec 下执行断点，一直 F5 到弹计算器。
5. 看断点记录窗口/`bl`，确认 WinExec 前最近命中的是拷贝相关断点地址。
6. `sxe ld:MSCOMCTL.OCX` 等模块加载（此前模块未加载）；加载后在拷贝地址下断（如 `bp 275C87CB`），F5 数次。
7. 断在 `rep movs dword ptr es:[edi], dword ptr [esi]` 且正在拷贝 shellcode → 确认溢出点。
8. 回到 `275c89c7` 看函数（IDA）：栈分配 0x14 字节、先拷 0xC(12) 字节剩 8 字节、`dwBytes >= 8` 判断后第二次按 dwBytes 拷贝 → 根因确认。
9. 从 RTF 提取 objdata → OLE 对象，在十六进制视图看 `Cobj`（43 6f 62 6a）与 0x8282 长度字段、shellcode。

## PoC

原文的 WinDbg 操作序列（地址/取值为文中样例）：

```text
0:005> bp WinExec
...
0:005> kb
ChildEBP RetAddr  Args to Child
00127ab8 00127d86 089246e0 ...   kernel32!WinExec
00127ae8 275c8a0a ...
...
00127b24 00127b9d ...            MSCOMCTL!DllGetClassObject+0x41cc6

0:005> ba w4 00127bed
Data breakpoint must be aligned
Syntax error in 'ba w4 00127bed'
0:005> ba w4 00127bec         # 地址减 1 对齐
0:005> bl                     # 0: kernel32!WinExec   1: 00127bec w 4
...
0:005> sxe ld:MSCOMCTL.OCX    # 等动态模块加载
0:005> bp 275C87CB            # 拷贝点（rep movsd）
0:005> bl                     # 0: kernel32!WinExec   1: 275c87cb MSCOMCTL!DllGetClassObject+0x41a87
...
Breakpoint 1 hit: eax=00008282 ... eip=275c87cb
275c87cb f3a5  rep movs dword ptr es:[edi], dword ptr [esi]
```

IDA 伪代码关键片段（原文截图）：

```c
result = overflow_fun((int)&v5, bstrString, 0xCu);   // 拷贝12个字节，剩下8个字节
if ( result >= 0 ) {
  if ( v5 == 0x6A626F43 && dwBytes >= 8 ) {          // 对 Cobj 对象比较，对复制大小进行判断
    v4 = overflow_fun((int)&v7, v2, dwBytes);        // 拷贝 shellcode，超过8个字节导致栈溢出
    ...
```

内存对照（00127b08 起）：`43 6f 62 6a 64 00 00 00 82 82 00 00 ...`（`Cobj` + 0x8282）。

## 变体与关联

- 关联 [[binary-pwn-stack-cve-2012-0158-mscomctl-cobj-load-listview-overflow]]：CVE-2012-0158 漏洞利用链本体（Cobj 记录、jmp esp、shellcode、Excel 构造）。
- 关联 [[code-analysis-dynamic-debugging-windbg-crash-stack-backtrace-dynamic-dll-overflow-locate]]：同一样本的另一种切入——从崩溃（EIP 被 41414141 覆盖）做 `dps` 栈转储 + `ub` 反汇编 + `sxe ld` 回溯；本卡是从“样本已成功调用 WinExec”的断点命中 + 栈返回地址 + 内存写断点（对齐）切入，入口条件与步骤不同。
- 变体：没有可下断的 API 特征时改用崩溃/栈转储法；模块已加载时可省 `sxe ld` 直接下断；数据断点可按宽度用 w1/w2/w4（地址对齐 1/2/4 字节）；栈上有多处 shellcode 时对可疑地址逐个下内存写断点看谁在写。
- 边界：x86 硬件数据断点只有 4 个（DR0–DR3）；样本会真实执行 shellcode，必须在隔离环境分析；样本未成功利用（无弹窗/无 API 命中）时该法不适用。

## 检测与防御

- 分析侧：数据断点 `ba w4` 要对齐，否则 “Data breakpoint must be aligned”；对随文档动态加载的模块（如 MSCOMCTL.OCX）用 `sxe ld:<module>` 抓加载事件后再下断；`bl`/断点记录窗口用于把 WinExec 命中与前一个拷贝断点关联起来。
- 防御侧：返回地址落在栈上（ret2stack/栈上 shellcode）以及 Office 进程动态加载 MSCOMCTL.OCX 后调用 WinExec 是恶意文档利用的强特征；打 MS12-027 补丁、禁用/提示 ActiveX 与嵌入对象、启用 DEP/ASLR 与 ASR 规则，文档在沙箱中打开。
- 隔离：样本分析在隔离虚拟机/沙箱中进行，`WinExec` 弹计算器代表真实执行了恶意代码。
