---
id: ctf-reverse-rc4-xor-instruction-breakpoint-keystream-log
title: RC4 逐字节异或指令处下 IDA 条件断点打印密钥流寄存器：绕过 KSA 逆向，直接与比较常量异或还原明文
type: scenario
domain: ctf
path: ctf/reverse
technique: rc4-xor-instruction-breakpoint-keystream-log
tags:
- ctf
- reverse
- rc4
- dynamic-analysis
- breakpoint
- idapython
- keystream
- ptrace
- anti-debug
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1336
  verified_at: '2026-12-17T00:00:40+08:00'
  notes: 已对照原文全文核对：ptrace 反调试直接 jmp、文件 lla/la、双 256 次循环 RC4、00000F5F 异或处条件断点 print(GetRegValue('ecx'))、53 个常量数组与按 33 字节异或脚本均与原文一致；无比赛名/题目名/来源 URL；无版本信息；dedup 复核与 S 状态 dump 候选同 sink 但 PoC/触发条件不同，保留成立。
url: /docs/ctf/reverse/ctf-reverse-rc4-xor-instruction-breakpoint-keystream-log/
draft: false
kb_aliases:
- RC4 异或断点导密钥流
- 条件断点打印 ecx 密钥流
- 跳过 KSA 直接取 keystream
- GetRegValue 打印密钥流
- ptrace 反调试 patch 后 RC4
---

## 一句话结论

样本开头用 ptrace 做反调试（直接 patch/跳转绕过），核心加密函数有两个 256 次循环的 RC4 KSA + PRGA（`a5[k] = S[(S[i]+S[j])] ^ input[k]`）；逆向不必复现 KSA/PRGA——只要在 PRGA 里那条异或指令（样本 00000F5F）下 IDA 条件断点并写 `print(GetRegValue('ecx'))`，每次命中把密钥流字节打印到 Output 窗口，收集后与比较常量数组逐字节异或即可还原明文。

## 原理

- **RC4 识别特征**：256 字节 S 数组先 `S[i]=i`，再用 key 做 KSA（`j = (j + S[i] + key[i % keylen]) & 0xff; swap(S[i], S[j])`），PRGA 中 `i = (i+1) & 0xff; j = (j + S[i]) & 0xff; swap(S[i], S[j]); out[k] = S[(S[i]+S[j]) & 0xff] ^ in[k]`。伪代码里两个 256 次循环 + 一个 `S[S[v13]+S[v12]] ^ input[k]` 即足以确认。
- **关键观察**：与输入异或的那个字节就是每轮密钥流；最终比较常量 = 密钥流 ^ 明文，因此明文 = 常量 ^ 密钥流。
- **断点取流**：在异或指令处下断点，每次执行前用 IDAPython 条件表达式 `print(GetRegValue('ecx'))`（保存密钥流字节的寄存器按实际反汇编可能是 eax/ecx/edx 等）把该字节输出到 IDA Output；输入长度 n 字节就会打印 n 次，得到完整密钥流，无需理解 KSA 细节。
- **替代做法**：若能从文件读出 key（样本从文件 `la` 读取 key、从 `lla` 读入输入），也可直接调用标准 RC4 解密；或在比较/异或后 dump 生成的密文并逆运算。
- **反调试**：开头 ptrace(PTRACE_TRACEME) 之类检测在调试器下会返回失败并改变分支；把它 patch 成 jmp 或改分支即可继续调试。

## 触发条件

- 样本是本地可运行、可用 IDA 调试的 RC4（或 RC4 变体）校验程序，加密结果与常量比较。
- 能在异或指令处下断点；密钥流寄存器可读（或在比较处能 dump 中间数组）。
- 开头可能有 ptrace 反调试，需要先 patch 或跳过。

## 利用步骤

1. 反汇编入口，找到 ptrace 反调试调用（如 `ptrace(PTRACE_TRACEME,0,0,0)` 判断返回值），把条件跳转 patch 成直接通过或改寄存器绕过。
2. 定位加密函数：确认两个 256 次循环（KSA）与逐字节 `S[S[i]+S[j]] ^ input[k]` 的 PRGA，记下异或指令地址。
3. 在该异或指令下断点，编辑断点条件为 IDAPython 表达式 `print(GetRegValue('ecx'))`（寄存器按实际寄存器分配调整）；运行并触发校验，Output 窗口每命中一行即一字节密钥流。
4. 把打印的密钥流保存为数组/文件；同时从反汇编中导出被比较的常量数组（期望密文）。
5. 逐字节异或 `plain[i] = const[i] ^ keystream[i]` 得明文；若输入前还有一层变换（如 base64/反转），再做对应逆变换。
6. 若不方便用条件断点打印，可改在比较函数（memcmp/strcmp）前 dump 已加密的中间数组与常量，等效取流。

## PoC

```python
# 原文做法：异或指令处条件断点打印的密钥流存为文件 ll，再与比较常量数组逐字节异或
ct = [219, 87, 247, 80, 74, 188, 141, 29, 127, 165, 123, 43, 219, 11, 64, 236,
      244, 233, 240, 132, 136, 239, 180, 2, 232, 137, 128, 129, 139, 1, 251, 46,
      19, 18, 176, 44, 71, 111, 163, 36, 109, 38, 229, 248, 92, 183, 230, 30,
      75, 97, 236, 159, 242]
ks = open('ll', 'rb').read()            # IDA 断点打印导出的密钥流（每字节一个）
n = 33                                  # 原文脚本按 33 字节循环，按实际比较长度调整
print(''.join(chr(ct[i] ^ ks[i]) for i in range(n)))
```

```text
; IDA 断点条件（异或指令处）：
print(GetRegValue('ecx'))
```

## 变体与关联

- 变体：把条件断点换成在 PRGA 入口断下后从 Locals 导出 256 字节 S 状态并重放 PRGA，也能绕过 KSA；见 [[ctf-reverse-rc4-runtime-sbox-state-dump-prga-replay]]。
- 变体：若比较前没有异或（直接 memcmp 密文），可 dump 密文后按标准 RC4 解密（key 可读时）。
- 关联：[[ctf-reverse-ptrace-traceme-patch-stack-selfdecrypt-dump]]（ptrace 反调试 patch 的同类处理）。
- 关联：[[tools-ida-python-conditional-breakpoint-register]]（IDA 条件断点 + IDAPython 打印寄存器的通用手法）。
- 边界：异或指令被内联/循环展开、多寄存器并行（SIMD）时需改在数据缓冲处 dump；若程序有多段 RC4 或运行中重置状态，需对齐每次密钥流。

## 检测与防御

- 对分析方：从“256 状态 + 双循环 + S 查表异或输入”快速识别 RC4，直接对异或点取流最省事。
- 对防护方（反分析）：保留反调试、运行时生成 key、避免明文比较数组常驻（比较前才解密/哈希）、把 PRGA 与业务交织，增加断点取流的成本。
- 检测特征：样本含 ptrace 调用与 256 字节 S 数组；比较前存在 `S[(S[i]+S[j])] ^ in[k]` 形态的异或指令。
