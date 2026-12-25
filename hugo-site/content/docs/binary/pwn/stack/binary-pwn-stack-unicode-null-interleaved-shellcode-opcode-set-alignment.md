---
id: binary-pwn-stack-unicode-null-interleaved-shellcode-opcode-set-alignment
title: ASCII→Unicode 转换（每字节后插 0x00）约束下的 shellcode 指令集与对齐：0x00XX00XX 返回地址、单字节 opcode 清单、04 00 伪 NOP 与双落点安全字节对
type: scenario
domain: binary
path: binary/pwn/stack
technique: unicode-null-interleaved-shellcode-opcode-set-alignment
tags:
- pwn
- stack-overflow
- shellcode
- unicode
- encoding-constraint
- opcode
- x86
- exploit-development
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1466
  verified_at: '2026-12-21T09:35:32+08:00'
  notes: 已对照原文（第一部分 Introduction/Our Instructions Set/Possibilities）核对：Hello World! 逐字节后插 00 的 Unicode 例、Win32 0x00401000 起与 00??00?? 返回地址、填 S(0x53) 得 0x00530053 并落回另一请求缓冲区的历史案例（原文产品名已匿名为某 Web 服务器）、不可用指令（EB/E9、FF/EA、Jcc、LOOP、REP、E8 00??00??、SETcc、88-8B 00、A1-A3）、可用指令（单字节 opcode、B_ 00、B_ 00 ?? 00 ??、C6 00 ??、00 __、35、6A 00/68、A4）、04 00 伪 NOP 与 00 04 00=add [2*eax],al 及 06/0F 00 0F/2E 00 2E/2F/37 双落点字节对均与原文一致；原文第一部分只到指令级分析，卡内已注明完整字节流排布在后续章节。dedup：自身自比外，仅与本篇姊妹卡 cosine 0.917/trigram 0.18（同源互补：指令集与对齐 vs 常量拼装，非同链），既有 win32 unicode SEH 卡与其它 unicode shellcode 卡为 related（trigram 0.13 等）。未实测。
url: /docs/binary/pwn/stack/binary-pwn-stack-unicode-null-interleaved-shellcode-opcode-set-alignment/
draft: false
kb_aliases:
- Unicode 约束 shellcode 指令集
- ASCII 转 Unicode 溢出 shellcode
- 0x00 交错 shellcode
- Unicode-Proof shellcode
- 每字节后补 0x00 的 shellcode 编写
- 04 00 伪 NOP 对齐滑行
- 0x00XX00XX 返回地址
---

## 一句话结论

当溢出前输入被按「每个 ASCII 字节后补 0x00」转成 Unicode（UTF-16LE）时，shellcode 只能落在「偶数字节为任意非零字节、奇数字节恒为 0x00」的交错字节流里：JMP/Jcc/LOOP/REP/CALL/SETcc 等需要连续非零字节的指令全部不可用，只剩单字节 opcode（XCHG/PUSH/POP/INC/DEC、`B_ 00`、`A4`）、`mov r32,0x??00??00`、`xor eax,0x??00??00`、`push 0x??00??00`、`C6 00 ??`、`00 __`（add）等；指令按奇偶位对齐排布，并用 `04 00`（add al,0）这类「双落点安全」字节对滑过 0x00 落点。

## 原理

- **约束来源**：C 型字符串转 Unicode 时每个字节被展开成两字节，原文例：`Hello World!` → `48 00 65 00 6C 00 6C 00 6F 00 ...`，即原字节 x 后跟 0x00。溢出的是转换后的缓冲区，所有可写字节都是「偶数位 x、奇数位 00」的交错形态。
- **返回地址形态**：Win32 下进程通常从 0x00401000 起，被覆盖的 EIP 只能是 `00??00??`（`0x00XX00XX`）形态。原文的历史案例：某 Web 服务器的 `.ida` 路径溢出（`GET /NULL.ida?[BUFFER]=x HTTP/1.1` + 另一请求头 `Alex: [ANY]`），[BUFFER] 被 Unicode 化后覆盖 EIP；把 [BUFFER] 填满 `S`（0x53）得到内存 `00 53 00 53 ...`，EIP=0x00530053，落回 0x0053xxxx 处（该请求另一头缓冲区所在），把 shellcode 放在那里。
- **不可用的指令**（原文判据：必须能嵌进「x 00」交错字节流，且不能用硬编码绝对地址）：
  - JMP：相对跳转 EB/E9 后的偏移字节只能是 0x00（等于跳到下一条，无意义）；FF/EA 绝对跳转后跟不了 0x00；
  - Jcc：近/远形式都需要连续两个非零字节（如 0F 8x），不可用；
  - LOOP/LOOPcc：E0/E1/E2 后须跟距离字节；
  - REP/REPcc：都以两字节 opcode 开头；
  - CALL：E8 后的 rel32 只能排成 `E8 00 ?? 00 ??`，跳距至少 0x01000000，不可用；CALL r32 也不行；
  - SETcc：0F 9x 两个非零字节；
  - `88 00` / `89 00` / `8A 00` / `8B 00`（mov [eax],al 等）原文判为不可用；`A1`/`A2`/`A3`（mov eax,[0x??00??00] 等）需要硬编码地址，也不用。
- **可用的指令**（单字节 opcode 与带 0x00 占位的指令）：
  - 单字节：`XCHG r32,r32`、`POP r32`、`PUSH r32`、`INC/DEC r32`；
  - `B_ 00` → `mov r8, 0`；`A4` → `movsb`；
  - `B_ 00 ?? 00 ??` → `mov r32, 0x??00??00`（imm32 的第 1、3 个字节为 0x00）；
  - `C6 00 ??` → `mov byte [eax], imm8`（写内存补字节）；
  - `00 __` → `add [r32], r8`（借寄存器指针在内存里加字节）/ `add r8, r8`（如 add al,ch）；
  - `35 00 ?? 00 ??` → `xor eax, 0x??00??00`；
  - `6A 00` → `push 0`；`68 00 ?? 00 ??` → `push 0x??00??00`。
- **对齐与「伪 NOP」**：返回到 ADDR（偶位）和 ADDR+1（落到 0x00 上）执行流完全不同。`04 00` = `add al, 0x0` 可当 NOP；若落在 0x00 上则读成 `00 04 00` = `add [2*eax], al`——只要 2*eax 是有效指针，落点偏一位也能滑过去。原文列出的同类「双落点安全」字节对（都依赖其寄存器为有效指针）：
  - `06` push es ／ `00 06` add [esi], al
  - `0F 00 0F` str [edi] ／ `00 0F` add [edi], cl
  - `2E 00 2E` add [cs:esi], ch ／ `00 2E` add [esi], ch
  - `2F` das ／ `002F` add [edi], ch
  - `37` aaa ／ `00 37` add [edi], dh
- 原文第一部分只给到指令级分析；如何把完整 shellcode 排进交错的字节流（对齐填充、自修改去 0x00、定位自身）属于它后续部分的「策略/定位」。

## 触发条件

- 漏洞程序在拷贝/使用前把输入按 C 字符串→Unicode 逐字节展开（每个输入字节后插 0x00），溢出发生在转换后的缓冲区上；没有别的未转换缓冲区可以放常规 shellcode（原文假设「所有缓冲区都是 unicode」）。
- 被覆盖的 EIP 只能是 `0x00XX00XX` 形态，且能通过重复某个字符 X 让该地址落在已映射/自控内存（原文 0x53 → 0x00530053）。
- 不能依赖绝对地址的 call/jmp，只能用上述受限 opcode 拼出等价操作。
- 对齐滑行用到的寄存器（如 EAX、ESI、EDI）需指向有效内存。

## 利用步骤

1. 确认转换：发可区分串（如 `AB`）看崩溃现场是否变成 `41 00 42 00`，EIP 是否为 `?? 00 ?? 00` 形态。
2. 定返回地址：找一个能用重复字符拼出的 `0x00XX00XX` 地址，指向已映射区/自己缓冲区（原文填 `S` 得 0x00530053）。
3. 只从可用指令集里选 opcode；需要 32 位常量时用字节寄存器加 CH 与栈错位技巧拼（见关联卡），不能直接 `mov eax, imm32` 装任意值。
4. 对齐：落在奇位 0x00 的指令用 `00 __`（add）吃掉 0x00；偶位用 `04 00`（add al,0）这类双落点安全对滑行，必要时靠 `00 04 00`（add [2*eax],al）并保证 2*eax 有效。
5. 没有可用的 Jcc/LOOP/REP：条件与循环只能靠自修改内存或展开的直线代码（原文第一部分未展开）。
6. 控制流转移用 `push eax; ret`（50 C3，见关联卡）。
7. 若请求里另有未转换的缓冲区（原文 `Alex:` 头那类），可把常规 shellcode 放那边，由 EIP 直接跳过去，绕开约束。

## PoC

```text
; 输入 "Hello" 经 ASCII→Unicode 后的内存（偶位 x，奇位 00）
48 00 65 00 6C 00 6C 00 6F 00
; EIP 槽只能是 00 ?? 00 ?? 形态；原文填 'S'(0x53) → 0x00530053

; 可用指令示例
04 00              ; add al, 0x0            ; 伪 NOP
                   ; 落点偏一位（从 00 起）: 00 04 00 = add [eax+eax], al
B8 00 34 00 AA     ; mov eax, 0xAA003400    ; imm 形如 0x??00??00
68 00 56 00 AA     ; push 0xAA005600
35 00 78 00 AA     ; xor eax, 0xAA007800
C6 00 58           ; mov byte [eax], 0x58   ; eax 须指向可写内存
6A 00              ; push 0
58                 ; pop eax                ; eax = 0
50                 ; push eax
C3                 ; ret                    ; EIP = eax，无跳转转移
```

## 变体与关联

- [[binary-pwn-stack-unicode-null-interleaved-shellcode-constant-build-push-ret]] — 同一约束下的 32 位常量拼装与 `push eax; ret` 控制流。
- [[binary-pwn-stack-win32-ascii-to-unicode-seh-venetian-alpha2]] — ASCII→Unicode 转换的 SEH 溢出实测路线：venetian 滑行 + alpha2 unicode 安全编码。
- 其他受限字符集 shellcode 对照：[[binary-pwn-stack-win32-visible-char-custom-decoder-sub-push]]、[[binary-pwn-sandbox-escape-alpha3-visible-shellcode-seccomp-orw]]、[[binary-pwn-sandbox-escape-high-nibble-zero-add-selfmodify-shellcode]]、[[binary-pwn-arm32-thumb-execve-shellcode-null-free]]。

## 检测与防御

- 防御：把输入转宽字符再拷贝的路径（MultiByteToWideChar / LCMapString / mbstowcs 等）按字符数做长度校验并改用安全函数；开启 /GS、SafeSEH、DEP、ASLR，让 `0x00XX00XX` 这类地址无处可跳、数据页不可执行。
- 检测：崩溃现场 EIP 为 `0x00XX00XX` 且 XX 是同一字符（如 0x00530053、0x00410041）是典型 Unicode 化溢出特征；输入里大量重复同一字符、或字节流呈「每字节后一个 0x00」规律间隔的载荷应告警；常规 shellcode 签名对交错形态会漏报，应按宽字符展开后再扫描。
- 审计：对「用户输入→宽字符转换→定长栈缓冲区拷贝」的调用链重点检查（原文举例即某 Web 服务器 .ida 路径）。
