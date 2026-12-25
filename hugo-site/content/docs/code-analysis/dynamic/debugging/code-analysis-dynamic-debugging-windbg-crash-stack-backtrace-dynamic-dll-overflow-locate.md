---
id: code-analysis-dynamic-debugging-windbg-crash-stack-backtrace-dynamic-dll-overflow-locate
title: WinDbg 崩溃栈回溯定位动态加载 DLL 内的溢出函数：dps 找栈上模块返回地址 + ub 反汇编 + sxe ld 模块加载断点 + 回溯函数开头
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: windbg-crash-stack-backtrace-dynamic-dll-overflow-locate
tags:
- reverse
- windows
- windbg
- debugging
- stack-backtrace
- crash-analysis
- exploit-development
- dll
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1202
  verified_at: '2026-12-14T01:21:40+08:00'
  notes: 已对照原文全文及全部9张截图核对：dps 栈转储、ub 反汇编 call、sxe ld 动态加载断点、ecx=0x20a0 与 0x8282 长度、ret 8 偏移 0x10 均一致；CVE-2012-0158 利用链由既有 verified 卡覆盖，本卡为可复用调试方法论，未验证点为未实际复现调试流程
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-windbg-crash-stack-backtrace-dynamic-dll-overflow-locate/
draft: false
kb_aliases:
- 栈回溯定位漏洞函数
- sxe ld 模块加载断点
- dps 栈转储找返回地址
- EIP 被覆盖后的崩溃分析
- 动态加载 DLL 溢出点定位
---

## 一句话结论

对一个运行即崩溃的 PoC（EIP 被 41414141 等填充值覆盖），在 WinDbg 崩溃现场用 `dps esp` 把栈按符号转储，找出栈上出现的未知模块返回地址，锁定溢出发生在该模块；用 `ub <地址>` 反汇编定位调用点，因模块是动态加载的用 `sxe ld:<模块>` 在加载时下断，在拷贝调用处单步观察栈破坏与长度寄存器，再沿栈上的返回地址回溯到函数开头（`push ebp`），最后到 IDA 按地址反编译确认溢出根因。

## 原理

- **崩溃现场本身就是线索**：EIP 被 0x41414141 这类填充模式覆盖，说明返回地址已被溢出数据改写；此时 ESP 通常未被破坏，栈上还保留着调用链各层的返回地址，只是被“淹没”在溢出数据中。
- **`dps` 按符号解析栈**：`dds`/`dqs` 分别把栈上值当 4/8 字节符号转储，`dps` 按当前处理器架构自动选择宽度。解析后栈上每个值会显示为 `模块!符号+偏移+地址` 或裸十六进制，只要某个模块的代码地址出现在栈上，就说明执行流经过该模块，溢出点大概率在其中。
- **`ub` 反向反汇编找调用点**：从栈上出现的候选地址向前反汇编，可看到调用该函数的 `call` 指令；`call` 的目标就是发生越界拷贝的函数，调用点前的 `rep movs`/`memcpy` 形态与当时的 `ecx`/长度寄存器能直接揭示拷贝长度来源。
- **动态加载模块需要 `sxe ld`**：Office 打开文档后才加载 MSCOMCTL.OCX 这类组件，进程启动时模块尚未映射，启动即下断无法命中；`sxe ld:<模块>` 让调试器在模块加载事件上中断，此后才能对模块内地址下断点。
- **步过验证溢出**：在可疑 `call` 处断下并步过（或步进观察 `rep movs` 的源/目标/计数），若调用后外层栈被填充模式覆盖，即可确认该函数是溢出点；长度寄存器明显偏大（如本例 0x8282 字节按 dword 复制折算 `ecx=0x8282>>2=0x20a0`）说明长度来自文件、未做边界校验。
- **回溯函数开头**：栈上返回地址指向的是上层函数的 `call` 下一条指令，用 `ub` 看该地址附近，往往就是函数序言（`push ebp`/`mov ebp,esp`），即函数入口；拿到入口地址后在 IDA 中 `G` 跳转反编译，即可读出“先读 0xC 字节覆盖长度变量、校验魔数后按文件长度二次复制”的根因。

## 触发条件

- 有能稳定触发崩溃的 PoC（文件/网络报文均可），且崩溃时 EIP/返回地址被可控数据覆盖；
- 崩溃进程加载了目标模块，模块可以是被文档/输入动态加载的 DLL（本例为 Office 打开文档后加载的 MSCOMCTL.OCX）；
- 能附加调试器（32 位进程用 WinDbg x86），且最好有同版本模块二进制可载入 IDA 做静态对照；
- 模块未剥离到无法定位的程度；无符号时仍可按“模块基址 + 偏移”记录地址。

## 利用步骤

1. WinDbg 附加目标进程（或设为用 PoC 文件启动），运行到崩溃；记录 EIP（如 0x41414141，说明返回地址被填充数据覆盖）与 ESP。
2. 在崩溃现场执行 `dps esp`（按架构自动 4/8 字节）转储栈：把每个值按符号解析，寻找出现的目标模块地址（如 `MSCOMCTL!DllGetClassObject+0x41cc6`），确定溢出发生在哪个模块。
3. 用 `ub <候选地址>` 反汇编该地址之前的指令，找到可疑的拷贝调用（如 `call MSCOMCTL!DllGetClassObject+0x41a29`），并查看调用前 `rep movs dword ptr es:[edi], dword ptr [esi]` 的 `ecx`（本例 0x20a0，对应文件长度字段 0x8282 字节）。
4. 模块为动态加载时，在启动时下断不会命中；用 `sxe ld:<模块名>` 让调试器在模块加载时中断，再在可疑 `call` 地址下断，重新运行 PoC。
5. 在 `call` 处步过/步进：观察拷贝源（文件缓冲）、目标（栈上小缓冲）与计数；调用返回后外层栈结构被 0x41414141 等填充覆盖，确认该函数即溢出点。
6. 沿栈回溯：栈上的返回地址（本例 0x275c89c7）处指令为 `push ebp`，即函数开头；在 IDA 跳到该地址反编译，确认形如 `copy(dst, src, cbSize)` 的伪代码，`cbSize` 来自文件且在魔数校验后直接使用。
7. 回到 PoC 文件用十六进制视图搜索填充值（如 41414141）与长度字段（如 0x8282），核对返回地址覆盖位置与 shellcode 偏移；若函数以 `ret 8` 之类带参数清理的指令返回，shellcode 相对返回地址的偏移要相应后移（本例约 0x10）。

## PoC

```text
0:000> g                        ; 运行 PoC 到崩溃
(崩溃) eip=41414141 esp=0011a78c
0:000> dps esp                  ; 栈按符号转储，找模块返回地址
0011a7xx  275c8a06  MSCOMCTL!DllGetClassObject+0x41cc6   ; 上层 call 的下一条
0011a7xx  275c89c7  MSCOMCTL!DllGetClassObject+0x41cc6   ; 函数开头(push ebp)
0:000> ub 275c8a05              ; 反汇编调用点之前
275c87cb f3a5      rep movs dword ptr es:[edi],dword ptr [esi]   ; ecx=0x20a0
275c8a05 e863d7ffff call MSCOMCTL!DllGetClassObject+0x41a29 (275c876d)
0:000> sxe ld:MSCOMCTL          ; 动态加载模块，加载时中断
0:000> bp 275c8a05              ; 在拷贝调用处下断，重放 PoC
0:000> g
```

```text
PoC 文件十六进制（示意，Office 文档内嵌控件持久化记录）：
... 43 6f 62 6a | 82 82 00 00 | ...        ; 'Cobj' 魔数 + 长度字段 0x8282
... 41 41 41 41 ...                        ; 填充覆盖返回地址
... [jmp esp 地址] [shellcode]             ; 返回后执行
```

## 变体与关联

- 关联：[[binary-pwn-stack-cve-2012-0158-mscomctl-cobj-load-listview-overflow]]——本文即该 CVE 的复现调试过程，完整利用链（Cobj 记录、jmp esp、shellcode）见该卡。
- 关联：[[code-analysis-cve-2010-2553-iccvid-cinepak-strip-count-qmemcpy-heap-overflow]]——同样用 `sxe ld` 断动态加载模块，但对象是堆溢出与页堆放大。
- 变体：模块已加载时可不重放，直接在崩溃后用 `lm` 找模块基址再下断；无符号时按“模块基址+偏移”记录候选地址。
- 变体：64 位进程 `dps` 自动按 8 字节解析；若栈被完全破坏，可改从崩溃前在模块加载断点处单步、或对可疑 API（如内存拷贝）下断反向回溯。
- 变体：静态侧可在文件格式层定位（如内嵌控件持久化记录、长度字段），与动态回溯互相印证。

## 检测与防御

- 防御侧：该手法用于漏洞复现与 PoC 分析；对防御方，EIP 被填充模式覆盖导致的崩溃是漏洞利用的强特征，EDR/崩溃上报可对 `0x41414141`、`0x42424242` 等 EIP 与 Office 进程加载 MSCOMCTL.OCX 后异常崩溃做检测。
- 加固：对文档解析与嵌入控件启用沙箱/攻击面减少规则，启用 DEP/ASLR 提高崩溃后利用难度；及时打补丁消除已知溢出点。
- 分析侧：`sxe ld` 断点会在模块加载时中断，调试恶意样本需在隔离环境进行；注意 PoC 文件本身是不可信数据，只分析不执行其载荷。
