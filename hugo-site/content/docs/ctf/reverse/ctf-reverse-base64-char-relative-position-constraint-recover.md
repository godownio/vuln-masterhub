---
id: ctf-reverse-base64-char-relative-position-constraint-recover
title: 输入经 base64 后做 25 条「单字符相等 / 两字符相对位置」校验：建 36 元字符表联立还原 base64 串
type: scenario
domain: ctf
path: ctf/reverse
technique: base64-char-relative-position-constraint-recover
tags:
- ctf
- reverse
- base64
- constraint-solving
- equations
- check-chain
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1336
  verified_at: '2026-12-17T00:00:23+08:00'
  notes: 已对照原文全文核对：输入先 base64 编码后 25 个 check（单字符/两字符相对位置）、36 元字符表逐项赋值脚本（含 k[1]=chr(50) 覆盖、Py3 base64.b64decode 适配）均与原文一致；无比赛名/题目名/来源 URL；无版本信息；dedup 复核仅 related 候选非同链。
url: /docs/ctf/reverse/ctf-reverse-base64-char-relative-position-constraint-recover/
draft: false
kb_aliases:
- base64 字符约束还原
- 25 个 check 求解
- 字符相对位置校验
- base64 编码后逐位检查
- 36 元约束表
---

## 一句话结论

样本先把输入做 base64 编码（得到 36 字符表），再执行 25 个 check——有的直接比较某一位字符，有的比较两位字符的相对位置（差值/相对大小）；把 36 个位置当作未知数，逐条把 check 代入成字符等式表联立求解，得到完整 base64 串后再解码即为明文。

## 原理

- base64 把输入字节按 3→4 展开为 64 字符集（`A-Za-z0-9+/`）上的定长字符串；本题 36 个 base64 字符对应 27 字节明文。
- 每个 check 只约束一个字符或两个字符间的相对关系（如 `k[i] = k[j] + d`、`k[a] < k[b]`、某位等于某常量），属于典型的小规模约束满足问题：未知数 36 个，约束 25 条加字符集限制，作者通过手工联立把每个位置一步步确定。
- 为什么成立：base64 输出字符按位置一一对应且字符集有限（64 个可打印字符）；每条 check 都是确定性的等式/差值约束，从一个已知字符可以沿差值链推出同组其它字符，多组约束合并后整张 36 元表即可还原。
- 若约束不足以唯一确定，可对 36 个字符建模（z3/枚举），用 base64 解码结果的可打印性或 flag 格式作额外约束筛解。

## 触发条件

- 输入经 base64 编码后进入逐字符/两字符关系校验；编码后长度固定（4 的倍数，本题 36）。
- 校验逻辑以大量 if/check 形式出现，每个只比较单个字符或两个字符的相对位置。
- 可静态或动态提取每条 check 的约束（常量、位置、差值关系）。

## 利用步骤

1. 定位输入读取与 base64 编码调用，确认编码后的缓冲区长度（36）与字符集。
2. 逐条提取 25 个 check：记录“位置 i = 常量字符”或“位置 i 与位置 j 的差值/相对大小关系”。
3. 建 36 元字符数组 `k[0..35]`，先填入直接等于常量的位置，再按差值关系逐项推导尚未确定的位置（同一差值组内从已知推未知）。
4. 把 36 个字符拼成 base64 串并解码；若存在多解，用解码结果可打印性/前缀格式筛选。
5. 若手工约束容易漏，可用 z3 对 36 个字符加全部 check 约束求解，或考虑 angr 符号执行（作者尝试 angr 未成功，手工求解更直接）。

## PoC

```python
import base64

table = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
k = [''] * 36
# 以下赋值即把 25 个 check 的等式/相对位置关系整理后的结果（示例）
k[0] = table[28]
k[1] = table[54]
k[2] = k[10] = table[((28 + 54) >> 2) + 1]
k[3] = 'j'
k[4] = chr(ord(k[0]) + 1)
k[12] = k[22] = k[24] = chr(ord(k[4]) - 1)
k[23] = k[11] = chr(48)
k[35] = chr(ord(k[11]) + 9)
k[6] = chr(ord(k[3]) - 32)
k[8] = chr(ord(k[0]) - 1)
k[27] = k[31] = chr(ord(k[4]) + 2)
k[25] = k[9] = chr(ord(k[27]) + 7)
k[13] = k[17] = k[21] = chr(ord(k[1]) + 1)
k[7] = 'p'
k[15] = chr(ord(k[7]) + 3)
k[14] = chr(ord(k[15]) + 1)
k[19] = 'z'
k[34] = chr(ord(k[0]) - 33)
k[5] = k[20] = k[29] = k[33] = 'X'
k[26] = chr(49)
k[16] = k[28] = chr(ord(k[9]) - 32)
k[1] = chr(50)
k[18] = k[30] = chr(ord(k[7]) - 30)
k[32] = k[4]

print(base64.b64decode(''.join(k)))
```

## 变体与关联

- 变体：约束改为“字符异或/加法关系”或跨位校验时，同样可以抽象成字符域方程，用 z3 对 36 个 0..63 的整数（映射到 base64 表）建模求解。
- 变体：若 check 数量少于位置数但能解码，可利用 base64 解码后的可打印字符约束补足。
- 关联：[[ctf-reverse-base64-table-index-mutation]]（base64 表/索引魔改类还原）。
- 关联：[[ctf-reverse-base64-group-char-swap-position-permutation]]（base64 字符位置置换类变换）。
- 关联：[[ctf-reverse-z3-constraint-equation-solve]]（约束方程求解的通用做法）。
- 边界：check 中若含非线性运算或依赖运行时随机数，需先还原运行时值或改用动态方法。

## 检测与防御

- 对分析方：先从编码函数确认是标准 base64 还是换表 base64，再把每个 check 翻译成“位置→字符”约束表，按差值链合并求解。
- 对防护方（出题/反分析）：把字面字符比较换成运行时计算（哈希、查表索引、混淆表达式），或让约束不足需结合执行流求解，可提高手工还原成本。
- 检测特征：程序在 base64 编码后出现几十个 if/check，每个只比较单字符或两字符差值；无整体 `strcmp`。
