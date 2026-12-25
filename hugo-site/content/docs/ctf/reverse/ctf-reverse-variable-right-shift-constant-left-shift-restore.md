---
id: ctf-reverse-variable-right-shift-constant-left-shift-restore
title: 逐位可变移位表 b[i] 的移位校验：校验常量 a[i] 与输入按 b[i] 移位比较，解密脚本对常量右移 b[i] 逐字符还原
type: scenario
domain: ctf
path: ctf/reverse
technique: variable-shift-table-constant-shift-back-restore
tags:
- ctf
- reverse
- bit-shift
- byte-transform
- inverse
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1336
  verified_at: '2026-12-17T00:03:08+08:00'
  notes: 已对照原文全文核对：checkAccessCode 逐字符按 b[i] 移位后与 30 个常量 a[i] 比较、a/b 数组 30 项与解密脚本（常量右移 b[i] 逐字符还原）均与原文一致，方向说明合理；无比赛名/题目名/来源 URL；无版本信息；dedup 复核仅 related 候选非同链。
url: /docs/ctf/reverse/ctf-reverse-variable-right-shift-constant-left-shift-restore/
draft: false
kb_aliases:
- 位置相关右移校验
- 移位表还原字符
- 常量右移 b[i]
- checkAccessCode 移位
- 可变位移逆向
---

## 一句话结论

`checkAccessCode` 对输入逐字符做位置相关的移位后与 30 个常量 `a[i]` 比较（原文描述为“把输入右移一定大小再跟常量对比”）；逆推时按同一张移位表 `b[i]` 把常量右移 `b[i]` 位即得原字符（`chr(a[i] >> b[i])`），30 个字符顺序拼接就是 flag。

## 原理

- 校验循环里第 i 个输入字符只与常量 `a[i]` 和移位量 `b[i]` 相关（样本 `b = [5,3,6,5,2,5,3,3,3,5,2,4,6,5,5,2,2,5,2,6,5,1,3,4,5,3,4,6,6,5]`）；常量是放大后的值（如 `0x0E60`、`0x3A8`、`0x1B80`），把 `a[i]` 右移 `b[i]` 位得到可打印字符（`0xE60>>5 = 0x73 = 's'`、`0x3A8>>3 = 0x75 = 'u'`、`0x1B80>>6 = 0x6E = 'n'`），与 flag 前缀吻合。
- 也就是说有效校验关系是 `a[i] >> b[i] == input[i]`（等价于校验时把输入左移 `b[i]` 后与 `a[i]` 比较；原文表述为“输入右移”）；无论哪种写法，结论都是逐字符独立、位置相关、可逆。
- 为什么可逆：移位量与位置绑定且已知，常量完整给出；对每个位置做一次固定右移即可，不涉及跨字节状态或密钥。
- 根据 flag 前缀校验方向：若某方向解出不可打印字符，说明实际是 `input[i] >> b[i] == const`（此时每个字符有 2^b 个候选，需要结合输出格式/后续校验或已解出的明文片段消歧）。

## 触发条件

- 校验函数对输入逐字符做按位置变化的移位/旋转后与常量数组比较，输入长度固定（样本 30）。
- 常量数组与移位量表可从反汇编/数据段提取；算法无跨字节状态。
- 有已知前缀或可打印字符约束可验证方向。

## 利用步骤

1. 反汇编定位 `checkAccessCode` 类校验函数，确认循环按索引 `i` 取 `b[i]` 对字符移位、再与 `a[i]` 比较。
2. 导出常量数组 `a` 与移位表 `b`（注意数组元素宽度：样本常量为 int）。
3. 按逆关系逐字符还原：`chr(a[i] >> b[i])`；如果解出不是可打印字符，尝试 `((a[i] << b[i]) | 低 b 位)` 的枚举并结合后续校验。
4. 拼接 30 字符输出并提交验证。
5. 若样本还额外做了整体反转/异或，再补对应逆变换。

## PoC

```python
a = [0x0E60, 0x3A8, 0x1B80, 0x0F60, 0x120, 0x0EA0, 0x188, 0x358, 0x1A0, 0x9A0,
     0x184, 0x4E0, 0x0C40, 0x0C20, 0x5A0, 0x1C8, 0x1D4, 0x9C0, 0x1CC, 0x0B40,
     0x0AE0, 0x62, 0x360, 0x340, 0x5A0, 0x180, 0x6E0, 0x0B40, 0x1540, 0x0FA0]
b = [5, 3, 6, 5, 2, 5, 3, 3, 3, 5, 2, 4, 6, 5, 5, 2, 2, 5, 2, 6, 5, 1, 3, 4, 5, 3, 4, 6, 6, 5]

print(''.join(chr(x >> s) for x, s in zip(a, b)))
```

## 变体与关联

- 变体：移位换成循环左移/右移（ROL/ROR）或按位置取模的移位量时，按位宽（8/16/32 位）做同样逆运算。
- 变体：若校验是 `(input >> b) == const`，先求 `const << b` 后再枚举被丢弃的低 b 位，利用可打印字符集缩小。
- 关联：[[ctf-reverse-right-shift-constraint-md5-bruteforce]]（右移约束 + 哈希过滤的爆破思路）。
- 关联：[[ctf-reverse-byte-multiply-reverse-26-byte-check-inverse]]（逐字节可逆变换 + 字符集枚举的同类题）。
- 边界：移位量或常量运行时生成、或每位相互耦合时，不能简单逐字符还原。

## 检测与防御

- 对分析方：看到 `>> b[i]` 与常量数组配对比较，先试直接对常量右移；用已知明文前缀快速确认方向。
- 对防护方（反分析）：避免把放大的明文常量直接放数组里；可改为运行时生成或链条式校验。
- 检测特征：循环中按索引取移位计数、对输入字符做移位后与同下标 int 常量比较。
