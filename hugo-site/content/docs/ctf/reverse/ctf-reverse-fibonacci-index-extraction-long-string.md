---
id: ctf-reverse-fibonacci-index-extraction-long-string
title: 长字符串 + 数列提示的下标取字符还原：以斐波那契前 N 项作 1-based 下标从长串拼出 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: fibonacci-index-extraction-from-long-string
tags:
- ctf
- reverse
- fibonacci
- index-extraction
- string
- encoding
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1122
  verified_at: '2026-12-13T05:34:52+08:00'
  notes: 已对照原文全文及14张图片核对；strings提示Leonardo_Fibonacci、3000字符长串、18项1-based取字符与原文EXP一致，标题别名正文无比赛名
url: /docs/ctf/reverse/ctf-reverse-fibonacci-index-extraction-long-string/
draft: false
kb_aliases:
- 斐波那契下标取字符
- Fibonacci 索引还原
- 数列下标选字符
- 长串按下标取值
---

## 一句话结论

逆向题里若程序引用一条远长于输出长度的字符串常量，且 `strings` 中恰好出现 `Leonardo_Fibonacci` 之类数列提示，而目标输出长度又与斐波那契项数吻合，直接把斐波那契数列前 N 项当作下标去长串里取字符即可拼出 flag；先用 flag 格式校验，出现双首字符等异常时调整序列起点与 0/1-based 基准。

## 原理

- **把"选哪些字符"变成秘密**：校验数据不是通过加密生成，而是把真实内容按某个**索引序列**分散放进一条长串（本例 3000 字符），程序只按下标序列取字符拼接后比较或输出。长串本身可视为随机噪声，静态看不到顺序，但索引序列是短的。
- **提示词直接给出序列类型**：二进制里硬编码的 `Leonardo_Fibonacci` 字符串既是题目提示也是线索；长串长度远大于输出长度（3000 对 18），说明绝大多数位置是冗余填充，只有少部分下标有意义。
- **长度吻合是判定依据**：输出长度 18 与"斐波那契数列前 18 项"一一对应。生成 1,1,2,3,5,8,...（从两个 1 开始）后，第 1 项与第 2 项都是 1，会让长串第 1 个字符被取两次——文章的输出恰好以两个相同字符开头（`ee...`），反证了"1-based 下标 + 从 1,1 开始"这一组合，而 0-based 或从 1,2 开始的解释都会让首字符对不上。
- **为什么容易一次命中**：索引序列生成简单、候选项极少（数列类型 × 起点 × 基准），逐个尝试并用 flag 前缀（如 `XXX{`、结尾 `}`、全可打印）就能快速判定。

## 触发条件

- 二进制/脚本中 `strings` 能看到数列名或提示（Fibonacci、prime、square、triangle 等），或函数名/常量名暗示数列。
- 存在一条长度远大于 flag 的字符串常量（数百到数千字符），校验逻辑只在其中引用少量下标。
- 目标输出长度已知或可推测（比较常量长度、提示、flag 格式），且与数列前 N 项个数吻合。

## 利用步骤

1. `strings`/IDA 查看提示词，确定数列类型；顺手确认长串常量的长度与内容。
2. 由 flag 长度或校验常量长度确定 N。
3. 生成斐波那契前 N 项（注意从 1,1 开始；开口门题为 1,1,2,3,5,8,13,21,...）。
4. 按 1-based 下标（`data[i-1]`）取值拼接；若首字符/整体不对，试 0-based、或把序列改为从 1,2 开始。
5. 用 flag 格式（前缀、花括号、可打印字符、语义单词）快速验证；不对就换相邻数列变体再试。
6. 拼出后套上题目要求的前缀/格式提交。

## PoC

```python
# data 为从二进制中提取的长串（勿整段贴入卡片）
data = open("encc.txt", encoding="utf-8").read().strip()
n = 18                          # 目标长度
fib = [1, 1]
while len(fib) < n:
    fib.append(fib[-1] + fib[-2])
print(''.join(data[i - 1] for i in fib[:n]))   # 1-based 下标
# 输出形如 ee710Vg7sKgwAQHNbS，套上题目前缀与花括号即 flag
```

若输出首字符只有一个或顺序整体偏移，改为 `data[i]`（0-based）或把 `fib` 初始化为 `[1, 2]` 后再试。

## 变体与关联

- **数列变体**：素数序列、平方/立方数、三角数、阶乘、2^k、等差/等比数列，以及由 PRNG/LFSR 生成的下标流；判定方式相同——提示词 + 长度吻合 + flag 格式。
- **下标基准变体**：1-based（VB/VBS/多数题解脚本）与 0-based（C 数组习惯）；长串含中文/多字节字符时，按字节下标还是字符下标要以程序语义为准。
- **同类"少数位置有意义"题型**：位图/掩码选位置（见 [[ctf-reverse-bitmask-target-table-position-recovery]]）、表格置换（见 [[ctf-reverse-matrix-permutation-xor-conditional-breakpoint-z3]]）。
- **边界**：长串可能是密钥流而非填充（此时取出的字符还要再做异或/解密）；也有的题下标序列本身被加密或藏在另一常量里，需要先还原序列再取值。

## 检测与防御

- **CTF 识别**：`strings` 出现数列提示 + 超长随机串 + 很短的比较常量，三件套同时出现时优先怀疑"下标取字符"；先算长度比，再试数列。
- **真正的防御**：这种手法只是位置秘密，不是加密——拿到二进制和长串的人总能还原；真实系统不要用"分散存储 + 隐藏索引"保护敏感数据，应使用标准密码学并对密钥做保护。
- **出题思路**：提示词可藏进字符串常量、函数名或错误信息；用重复项（如 Fibonacci 的双 1）制造首字符重复，能自然区分 0/1-based 基准，避免多解。
