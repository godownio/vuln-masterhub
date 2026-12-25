---
id: ctf-reverse-rc4-runtime-sbox-state-dump-prga-replay
title: 改版 RC4（自定义 KSA）逆向：动调在 PRGA 前 dump 256 字节状态与比较密文，重放 PRGA 解出明文
type: scenario
domain: ctf
path: ctf/reverse
technique: rc4-custom-ksa-runtime-state-dump-prga-replay
tags:
- ctf
- reverse
- rc4
- dynamic-analysis
- breakpoint
- ksa
- prga
- state-dump
- memcmp
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1112
  verified_at: '2026-12-13T03:58:31+08:00'
  notes: 已对照原文全文与全部28张图片核对：自定义KSA后PRGA结构（j=(j+S[i])%256加swap加S[S[i]+S[j]]异或）、PRGA前在v6=0断点经IDA Locals加Shift+E导出256字节状态、memcmp断点导出s2密文并注意小端序、明文先异或0x14的前置变换、用导出状态重放PRGA解出明文，均与原文一致；PoC中状态数组与密文数组首字节与原文导出一致。未发现需修改项
url: /docs/ctf/reverse/ctf-reverse-rc4-runtime-sbox-state-dump-prga-replay/
draft: false
kb_aliases:
- RC4 状态 dump
- KSA 状态动调提取
- PRGA 重放解密
- 改版 RC4 动调
- memcmp 断点取密文
---

## 一句话结论

样本使用 RC4 变体：key 先经过自定义 `sub_` 处理（KSA 被魔改或看不懂），然后才是“i/j 双指针自增、`j=(j+S[i])%256`、swap、取 `S[(S[i]+S[j])%256]` 异或输入”的 PRGA 循环，最后 `memcmp` 比较密文。逆向时不必还原 KSA：在 PRGA 循环入口断点，用 IDA Locals 展开状态数组并用 Shift+E 导出 256 字节运行时状态；再在 `memcmp` 处断点导出被比较的密文；用标准 PRGA 以导出的状态重放，即可得到明文（若明文加密前先与常量异或，解密后再异或该常量）。

## 原理

- **RC4 变体的识别特征**：出现 256 字节状态数组、两个模 256 指针 i/j、`j = (j + S[i]) % 256`、`swap(S[i], S[j])`、`S[(S[i] + S[j]) % 256]` 作密钥流并与输入异或。若在 PRGA 之前还有另一个 `sub_` 对 key/状态做预处理，即为“自定义 KSA”的改版 RC4。
- **为什么可跳过 KSA**：RC4 的加密结果只取决于 KSA 产生的最终 256 字节状态和 PRGA 循环；无论 KSA 多魔改，只要在“状态已就绪、PRGA 即将开始”的时点采样状态，后续 PRGA 就是确定的。逆向目标从“还原 key 派生算法”变为“在正确的中间状态采样”。
- **状态采样点**：在 PRGA 循环的首行（如 `v6 = 0; v7 = 0;`）下断点，程序停下时状态数组（局部变量，如 `char v9[264]`）已被 KSA 填好；IDA 的 Locals 窗口展开数组后可整段复制（Shift+E 导出 C 数组/十六进制）。
- **密文采样点**：校验通常是 `memcmp(input_after_enc, s2, len)`；在该处断点，双击 `s2` 并用同样的 Shift+E 导出内存，注意多字节常量在内存中的小端序。
- **前置变换**：若加密前明文先与常量（如 `0x14`）异或，则解出的明文需再异或一次同一常量。
- **为什么可靠**：给定同一状态与同一密文，重放 PRGA 必然产生同一密钥流，解密结果与程序内计算完全一致；这本质上是把“算法逆向”转化为“中间状态捕获”。

## 触发条件

- 本地可运行、可附加 IDA 调试器（或 gdb/x64dbg）的 RC4 变体验证程序；无强反调试与壳，或已脱壳。
- 能在 PRGA 循环入口断点并访问局部状态数组；能在比较函数处取得密文。
- 已知输入长度与比较长度（通常为 flag 长度）。

## 利用步骤

1. 识别 KSA + PRGA 结构，确认 PRGA 循环前有自定义 key 预处理（KSA 魔改）。
2. 在 PRGA 循环第一行下断点，运行到断点后打开 Locals 窗口，展开 256 字节状态数组，Shift+E 导出（如 Python 列表）。
3. 在 `memcmp`/密文比较处下断点，导出被比较的密文数组；记录大小端。
4. 用导出的状态重放 PRGA：`i=(i+1)%256; j=(j+S[i])%256; swap(S[i],S[j]); plain = ct ^ S[(S[i]+S[j])%256]`，若程序有前置异或常量先补上。
5. 拼接输出得到明文/flag；若程序还会对明文做顺序变换，再逆变换。

## PoC

```python
S = [0x31, 0x50, 0x52, 0xC1, ...]   # PRGA 前从 Locals dump 的 256 字节状态
ct = [0x94, 0x5B, 0x7D, 0x04, ...]  # memcmp 断点导出的密文
v6 = v7 = 0
flag = []
for b in ct:
    v6 = (v6 + 1) % 256
    v7 = (v7 + S[v6]) % 256
    S[v6], S[v7] = S[v7], S[v6]
    flag.append(chr(S[(S[v6] + S[v7]) % 256] ^ b ^ 0x14))  # 0x14 为样例前置异或常量
print(''.join(flag))
```

## 变体与关联

- 同思路可只 dump PRGA 每轮的密钥流或直接在比较处 hook，跳过整个 PRGA 复现。
- 与 [[code-analysis-reverse-modified-rc6-key-schedule-gdb-rk-decrypt]] 同类：都是“KSA/密钥调度被改，改用调试器在运行时导出中间密钥材料再重构解密器”，但本卡针对 RC4 状态数组与 PRGA 重放。
- 与 [[ctf-reverse-android-frida-keystream-recovery-bypass-rc4-compare]] 的 hook 密钥流思路互补。
- 边界：采样点必须在 KSA 完成后、PRGA 消耗状态前；若程序在 PRGA 前复制或二次变换状态，需选对数组；多段/多次 RC4 需保证每段状态与密文对齐。

## 检测与防御

- 对分析方：优先寻找“状态初始化完成/PRGA 开始”的循环边界作为采样点，而非硬啃 KSA。
- 对防护方（反分析）：反调试、状态使用后立即清零、比较前对密文做哈希/分块比较、把 PRGA 与业务逻辑交织，均可提高中间状态捕获难度。
