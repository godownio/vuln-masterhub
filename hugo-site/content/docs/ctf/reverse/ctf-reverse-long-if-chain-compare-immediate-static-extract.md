---
id: ctf-reverse-long-if-chain-compare-immediate-static-extract
title: 逐字节 if 比较链（3296 个 cmp）静态还原：按 cmp al,imm8 与 xor+cmp 机器码模板批量抽取期望字节
type: scenario
domain: ctf
path: ctf/reverse
technique: long-if-chain-compare-immediate-static-extract
tags:
- ctf
- reverse
- static-analysis
- compare-chain
- pattern-scan
- xor
- pe
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1336
  verified_at: '2026-12-17T00:00:17+08:00'
  notes: 已对照原文全文核对：输入长度 3296 与 3296 个 if 逐字节比对、cmp al,imm8（3C xx 74）与 xor+cmp（80 75 dd tt 80 7D dd kk）两种机器码模板、从 0x74C 起扫描的抽取脚本、答案在输出中间均与原文一致；无比赛名/题目名/来源 URL；无版本信息；dedup 复核候选 verdict=new 非同链。
url: /docs/ctf/reverse/ctf-reverse-long-if-chain-compare-immediate-static-extract/
draft: false
kb_aliases:
- 逐字节 if 比较链提取
- 3296 个 if 比较
- cmp al imm8 机器码扫描
- xor cmp 立即数异或提取
- 比较链常量静态抽取
- 超长 if 链自动化
---

## 一句话结论

样本先要求输入长度等于 3296，随后用 3296 段几乎相同的 if 逐字节校验：每段要么是 `cmp al, imm8; jz next`（机器码 `3C xx 74`），要么先 `xor byte [var], imm8` 再 `cmp byte [var], imm8; jz next`（机器码 `80 75 dd tt 80 7D dd kk`）；按这些机器码模板扫描二进制即可按顺序批量抽出 3296 个期望字节（xor 型取两立即数异或），拼出完整输入，无需逐段阅读反汇编。

## 原理

- 逐字节比较链由编译器按固定模板生成，机器码布局稳定：
  - **直接比较**：`movzx eax, byte ptr [rax+off]; cmp al, 0x68; jz short next` → 关键字节 `3C 68 74 ...`。`3C` 是 `cmp al, imm8`，紧跟的立即数就是期望字符；后面的 `74`（jz short）可作为“这是比较链节点”的确认。
  - **异或后比较**：`mov al,[buf+2]; xor [rbp+var_1], 0xEB; cmp [rbp+var_1], 0x8E; jz ...` → 机器码 `80 75 dd EB 80 7D dd 8E`。`80 /6` 是 `xor r/m8, imm8`（ModRM `75` = `[rbp+disp8]`），立即数 t=0xEB；随后 `80 /7` 是 `cmp r/m8, imm8`（ModRM `7D`），立即数 k=0x8E；输入字节 = t ^ k。
- 比较链从头到尾与输入字节一一对应并顺序排列，因此按扫描出现顺序输出期望字节即可还原整个 3296 字节输入。
- 为什么能自动化：每个节点没有控制流交叉、没有随机化，特征字节短且重复；只需确定比较链起点（样本约在 0x74C 之后）即可顺序扫描，避免误命中其它 `cmp`。
- 该做法本质是“静态模式匹配代替符号执行/逐分支阅读”，对成百上千个重复比较节点最快；若编译器寄存器/指令形态不同（如用 `cmp byte ptr [mem], imm8` 的 `80 /7` 或其它寄存器分配），则改为按指令语义遍历。

## 触发条件

- 样本对定长输入做逐字节比较（数百到数千个 if 分支），编译产物中比较节点形态重复。
- 二进制静态可读（无壳或已脱壳、无反调试或可静态绕过）；输入与立即数直接比较，或只做一次 `xor` 再比较。
- 能从反汇编确定比较链起点（或直接用特征模板在 `.text` 中搜索）。

## 利用步骤

1. 反汇编定位长度检查（`strlen`/逐字节比对长度 3296）与比较链起始地址（样本比较链起始约 0x774，脚本从文件偏移 0x74C 起扫描）。
2. 确认比较链的两种机器码模板：`3C <imm8> 74` 与 `80 75 <disp8> <imm8> 80 7D <disp8> <imm8>`。
3. 用脚本从比较链起点向前扫描（或在 `.text` 中按模板找），按出现顺序收集期望字节：直接型写入 imm8，xor 型写入 t ^ k。
4. 将收集到的 3296 字节写成输入文件提交；若程序输出含引导文本，答案通常在输出中间一段。
5. 若模板对不上，改用 IDAPython 按指令语义遍历（识别 `CMP` 的立即数、`XOR` 的立即数后跟 `CMP`），不要硬编码字节。

## PoC

```python
# 按机器码模板顺序抽取逐字节比较链的期望输入（偏移与模板需按实际样本校准）
data = open('bin', 'rb').read()
out = bytearray()
i = 0x74C                      # 比较链起点附近
while i < len(data) - 8:
    b = data[i]
    if b == 0x3C and data[i+2] == 0x74:          # cmp al, imm8; jz short
        out.append(data[i+1])
        i += 3
        continue
    if b == 0x80 and data[i+1] == 0x75:          # xor byte [rbp+disp8], t
        t = data[i+3]
        if data[i+4] == 0x80 and data[i+5] == 0x7D:
            k = data[i+7]                        # cmp byte [rbp+disp8], k
            out.append(t ^ k)
            i += 8
            continue
    i += 1
print(len(out))                # 应为 3296
open('input.txt', 'wb').write(bytes(out))
```

## 变体与关联

- 变体：只有 xor 型（先异或常量再比较）时，取两个立即数异或即为输入；只有直接型时，直接取 `cmp` 立即数。
- 变体：比较常量不连续或中间夹杂其它逻辑时，改用 IDAPython 逐指令扫描（匹配 `XOR`→`CMP` 对或 `CMP` 立即数并检查后随 `Jcc`），比字节模板更稳。
- 关联：[[ctf-reverse-wordy-jmp-db-patch-putchar-extract]]（同样用 IDAPython 从重复指令模式自动还原数据）。
- 关联：[[ctf-reverse-batch-funcn-linear-equations-idapython-z3]]（批量提取约束再求解的另一条思路）。
- 边界：比较链被混淆/虚拟化、比较值运行时生成（非立即数）、或每个节点还混入额外运算时，本模板失效，需要提取语义或走动态调试。

## 检测与防御

- 对分析方：优先在静态阶段识别“重复比较节点 + 定长输入”的结构，先找长度检查与链起点，再模板化抽取。
- 对防护方（出题/反分析）：避免把期望值以明文立即数写在比较链里——可改为运行时派生（哈希/加密后整体比较）、比较链虚拟化、插入花指令或反调试，使字节模板扫描无法直接还原。
- 检测特征：`.text` 中出现数百上千个相邻、形态相同的 `cmp al, imm8; jz` 或 `xor [mem], imm8; cmp [mem], imm8; jz` 序列，即为逐字节比较链。
