---
id: ctf-reverse-pe-staged-xor-base64-plus2-ollydbg-register-dump
title: 32 位 PE 四段递进校验（8+5+9+6+末位 }）：在 XOR/CMP 指令下 OllyDbg 断点逐次取 EBX/EBP/EDX 寄存器常量，Python 按 XOR 110、减 2、Base64 逐段反推
type: scenario
domain: ctf
path: ctf/reverse
technique: pe-staged-validation-ollydbg-register-xor-base64-plus2
tags:
- ctf
- reverse
- windows
- pe
- ollydbg
- dynamic-analysis
- xor
- base64
- register
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1373
  verified_at: '2026-12-18T18:48:33+08:00'
  notes: 已对照原文全文与 28 张截图核对：主体逻辑（strlen==29、input[28]==125、8+5+9+6 四段递进）与 IDA 伪代码、OD 汇编（00401258 循环头 lea ebx,[ecx+eax]、0040126B mov ebx,[ebx*4+40803C]、00401272 xor ebx,ebp、00401278 cmp、004011AC xor edi,ecx / 004011AE cmp edi,0x6E / 004011B5 add ecx,4、00401127 mov dl,[esp+eax+0x14] / mov bl,[esp+eax+0x24] / cmp dl,bl、00401036 movsx edi,[eax+edx] / movsx ebx,[ecx+eax] / add edi,2 / cmp edi,ebx）逐条一致；PoC 首关 EBX/EBP 数组与第二关 EDI=[61,11,95,8,67] 与截图一致，四关分别还原 8/5/9/6 位、拼接后程序显示 Congratulation（具体 flag 不写入卡片）。核对修正 2 处：第 1 关汇编地址笔误（原写 00401258 mov ebx…→0040126B xor…，按截图应为 0040126B mov / 00401272 xor，并订正循环头 00401258 的指令）；第 2 关 add ecx,0x4 取的是 dword 常量并补上 004011AC/004011AE/004011B5 地址。已同步 staging 草稿。dedup 复查：仅自身 duplicate，20 个候选全部 new（related 0），无同类卡。卡片无来源 URL、无比赛名/题目名；affected_versions 留空正确。
url: /docs/ctf/reverse/ctf-reverse-pe-staged-xor-base64-plus2-ollydbg-register-dump/
draft: false
kb_aliases:
- 分段校验 OD 动调取寄存器
- OllyDbg 断点记录 EBX EBP
- 四关异或 base64 逆向
- 动态调试取异或常量
- IDA 表达式复杂时动调读寄存器
- 逐段验证还原 flag
---

## 一句话结论

一个 32 位 PE 把 29 位输入拆成 8+5+9+6+末位 `}` 四段递进校验（前段全对才调用下一关 `sub_401170 → sub_401070 → sub_401000`）；每段的常量在静态反编译里被 IDA 表达成难读的运行时表达式（复杂下标、栈上局部数组、base64 表与目标数组），改在 OllyDbg 里对 XOR/CMP 等指令下断点、逐次记录寄存器（EBX/EBP/EDX）即可拿到运行时操作数，再用 Python 做 XOR / 减 2 / Base64 解码就能逐段还原输入。

## 原理

- **总约束**：`strlen(input) == 29`、`input[28] == '}'`（125）；各关逐段推进，只有某段比较计数满值才调下一关函数，否则提示错误。
- **第 1 关（main，前 8 位）**：`v5=8; do { if ((*input1 ^ dword_40803C[...]) == input[aMwwCTw - input]) ++v7; ++input1; --v5; } while (v5); if (v7 == 8) sub_401170(input)`。IDA 把下标写成 `(signed int)&input1[3 - (_DWORD)input1 % 8]` 这种难读形式；汇编是 `00401258 lea ebx,[ecx+eax]`（循环头，取模下标）→ `00401268 movsx ebp, [eax]` → `0040126B mov ebx, dword_40803C[ebx*4]` → `00401272 xor ebx, ebp` → `00401274 movsx ebp, [edx+eax]` → `00401278 cmp ebx, ebp`。在 00401253（循环开始前）、00401258（循环头）、00401278、00401282（循环尾）下断点，每轮记录 EBX（表元素）与 EBP（比较目标）→ `chr(EBX[i] ^ EBP[i])` 得前 8 位。
- **第 2 关（sub_401170，第 9-13 位）**：局部数组 v5..v9 在栈上连续（61,11,95,8,67）；`v1=8; v3=&v5; do { if ((*v3 ^ *(char*)(v1 + a1)) == 110) ++v2; ++v1; ++v3; } while (v1 < 13); if (v2 == 5) sub_401070(a1)`。即 `input[v1] = v5[i] ^ 110`；汇编 `004011AC xor edi, ecx; 004011AE cmp edi, 0x6E` 且 `004011B5 add ecx, 0x4` 取下一个 dword 常量。也可从栈里逐个把 v5 数组调出来。
- **第 3 关（sub_401070，第 14-22 位共 9 字符）**：`input1 = input + 14` 起每次取 3 字节，用表 `byte_40805C` 编码输出 4 个字符（标准 base64 编码），循环 3 次得 12 字符 `v11`；第二个 do 循环 12 次比较 `&v11[v9] == v15[v9]`（v8==12 才进 sub_401000）。汇编 `00401127 mov dl,[esp+eax+0x14]; mov bl,[esp+eax+0x24]; cmp dl,bl`（比较编码结果与目标）——在 00401127 下断点每次记录 EDX/DL 共 12 次 → 12 字符 base64 串 → base64 解码得 9 个字符。
- **第 4 关（sub_401000，第 23-28 位 6 字符）**：`result=22; do { if (*(char*)(result + input) + 2 == *((char*)&v3 + result - 22)) ++v2; ++result; } while (result < 28); if (v2 == 6) Congratulation`。v3 = `dword_4080C4`（6 字节常量数组）；汇编 `00401036 movsx edi,[eax+edx]; movsx ebx,[ecx+eax]; add edi,2; cmp edi,ebx`——EBX 即目标常量。在 00401036 下断点记 6 次 EBX → `chr(EBX[i] - 2)` 得 6 字符。
- **为什么用动调取寄存器**：这些常量数组在静态视角被优化/整理成别扭表达式（含运行时下标计算），静态算容易出错；在运算指令处下断点，寄存器里的就是运行时真值，且每轮循环取到的值按顺序一目了然。程序先经 UPX 类壳处理（Upx 静态脱壳机即可脱），进 IDA F5 得到分段逻辑。
- **段划分**：8 + 5 + 9 + 6 = 28，加末位 `}` = 29，与长度约束吻合。

## 触发条件

- 32 位 Windows PE（已脱 UPX 类壳）；
- 输入长度 29、最后一位 `}`；
- 校验被拆成多段且前段通过才进下一关；段内是输入与常量表的 XOR、加常量、base64 等可逆变换；
- 可动态调试（OllyDbg/x64dbg），可在运算/比较指令下断点读寄存器。

## 利用步骤

1. PEID 查壳、脱壳后拖入 IDA F5：看到 `strlen(input)==29`、`input[28]==125` 与 `v5=8` 的 do 循环，通过后调用 `sub_401170`。
2. 整理第 1 关：`(input1 ^ dword_40803C[...]) == input[...]` 的循环；在 OD 对 00401253/00401258/00401278/00401282 下断，随便输入 29 位（末位 `}`）跑程序，每轮在 XOR 处记录 EBX、CMP 处记录 EBP。
3. Python `chr(EBX[i] ^ EBP[i])` 得前 8 位。
4. 第 2 关：读 `sub_401170` 的 v5 数组（61,11,95,8,67），`chr(x ^ 110)` 得 5 位；也可动调从栈里取。
5. 第 3 关：在 00401127 下断，循环 12 次记录 EDX/DL → base64 串 → decode 得 9 位。
6. 第 4 关：在 00401036 下断，记录 6 次 EBX → `chr(EBX[i] - 2)` 得 6 位。
7. 拼 8+5+9+6 再加末位 `}`，输入程序验证（Congratulation）。

## PoC

```python
# 第 1 关：EBX / EBP 为 OD 断点逐轮记录值
EBX = [0xa, 0xf, 0x19, 0x31, 0x00, 0x14, 0x12, 0xc]
EBP = [0x6d, 0x77, 0x77, 0x5f, 0x63, 0x60, 0x74, 0x77]
print(''.join(chr(EBX[i] ^ EBP[i]) for i in range(8)))

# 第 2 关：v5 常量 ^ 110
EDI = [61, 11, 95, 8, 67]
print(''.join(chr(x ^ 110) for x in EDI))

# 第 3 关：OD 在 00401127 记录 12 次 EDX/DL → base64 解码 → 9 字符
# 第 4 关：OD 在 00401036 记录 6 次 EBX → chr(EBX[i] - 2) → 6 字符
```

```text
OllyDbg 下断点地址（IDA 反汇编对应）：00401253 / 00401258 / 00401278 / 00401282（第 1 关）
004011A8 附近 xor edi,ecx / cmp edi,6Eh（第 2 关）；00401127（第 3 关）；00401036（第 4 关）
```

说明：第 1、2 关数值取自原文 OD 截图与脚本；第 3、4 关只给出寄存器提取方式（原文截图给的是该次运行的寄存器列表），未复跑。

## 变体与关联

- [[ctf-reverse-rc4-xor-instruction-breakpoint-keystream-log]]：同为“在 XOR 指令处下断点记寄存器取运行时密钥流”的动调思路，但那是 RC4 密钥流；本卡是多段校验里取异或表/目标常量。
- [[ctf-reverse-smc-selfdecode-dynamic-call-register-follow]]：同为 OllyDbg 动调跟代码（SMC 自解码）；本卡是脱壳后普通分段校验的动调读常量。
- [[ctf-reverse-mod3-rotating-xor-constant-xref-hidden-validation]]：同为异或常量的静态/动调还原。
- 变体：第 3 关的 base64 可换任意自定表（识别 `>>2 & 0x3F`、`&3 <<4 | >>4`、`&0xF <<2 | >>6` 这类 3→4 拼接即 base64 家族）；第 4 关“+2”可换任意常量加减。
- 边界：段间有顺序依赖，前段没解出没法进下一关（要按序逐段动调）；如遇反调试/反动调需先处理。

## 检测与防御

- 这是逆向练习题，无攻防检测面；训练要点：遇到 IDA 表达式别扭的常量表（运行时下标、栈上局部数组、非标准数组别名），优先在运算/比较指令处下断点，按循环次数逐轮记录寄存器，再用 Python 批量还原。
- 出题视角：多段递进校验 + 运行时计算常量可增加静态分析难度，但寄存器断点记录仍可破解；可叠加反调试提高成本。
