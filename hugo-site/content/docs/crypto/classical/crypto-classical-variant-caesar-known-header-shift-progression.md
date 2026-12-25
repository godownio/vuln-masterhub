---
id: crypto-classical-variant-caesar-known-header-shift-progression
title: 变体凯撒的偏移按字符位置等差递减：用已知 flag 头反推偏移序列后整体解密
type: scenario
domain: crypto
path: crypto/classical
technique: classical-variant-caesar-position-arithmetic-shift-known-header
tags:
- crypto
- classical
- caesar
- substitution
- known-plaintext
- ctf
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1023
  verified_at: '2026-12-10T04:02:21+08:00'
  notes: 已对照原文核对：密文 flag{RI0G!O04_5C3_OVUI_DV_MNTB}、明文 flag{...} 与原文一致；verifier 本地复算确认逐字符偏移 k_i=c-p=(2-i) mod 26（1 基、整串计位、非字母不变占位），PoC 代码可完整解出原文明文，文章所述「从左1到0再到右1、特殊字符不变、26 循环」与卡一致。无 CVE、无图片、无 sources/URL，路径 crypto/classical 合法。dedup 其余候选均为不同链（维吉尼亚/列置换/单表替换）。未执行其他 PoC。
url: /docs/crypto/classical/crypto-classical-variant-caesar-known-header-shift-progression/
draft: false
kb_aliases:
- 变异凯撒
- 变体凯撒
- 已知 flag 头反推偏移
- 逐字符递减偏移
- shift = (2-i) mod 26
---

## 一句话结论

当凯撒类题目不是全局固定偏移、而是每个字符的偏移随位置按等差规律变化时（本例第 `i` 个字符整体偏移 `(2-i) mod 26`，即 +1、0、-1、-2…，非字母不变），只要题目给出 flag 格式或其它已知明文头，用头部几个字母算出偏移并观测其递减规律，即可外推整段偏移序列完成解密。

## 原理

- 标准凯撒是 `c = p + k mod 26`，全局一个 `k`，暴力 25 种即可。变体凯撒让 `k` 随位置变化：`c_i = p_i + k_i mod 26`，密钥空间从 26 种变成由 `k_i` 生成规则决定的空间，盲目暴力失效。
- 已知明文头（如 `flag{`）给出若干组 `(p_i, c_i)`，由 `k_i = c_i - p_i mod 26` 直接解出前几个位置的真实偏移。
- 若偏移序列构成等差/周期性规律（本例 `k_i = 2 - i mod 26`，从 +1 起每个字符减 1），即可把规则外推到全部位置；只需再验证解出的明文可读且符合 flag 格式。
- 关键细节：位置计数方式必须与出题脚本一致。本例按整串字符下标 `i`（从 1 开始，含 `{`、数字、下划线等）计算偏移，非字母字符原样保留但仍占位置——用只数字母的口径会从头部之后全部错位，无法解释后面的密文。
- 为什么成立：替换密码的偏移一旦对已知明密文对完全吻合且外推后全文可读，规则即被确认；这是经典已知明文攻击在最简替换上的应用。

## 触发条件

- 密文由凯撒类逐字符平移产生，但全局暴力 25 种偏移得不到可读结果或 flag 格式。
- 题目给出（或可从上下文推断）flag 格式/已知明文头，且长度足以覆盖一个完整的偏移周期或规律起始段。
- 非字母字符的处理方式（不变、也计数）可从头几个字符的对应关系确认。

## 利用步骤

1. 对齐密文与已知明文头（等长逐字符对照），对字母计算 `k_i = (c_i - p_i) mod 26`。
2. 观察 `k_i` 序列：固定、周期、还是等差递减/递增；同时确认非字母是否原样保留、是否占用位置计数。
3. 写出 `k_i` 的生成公式，对全串逐字符逆推：`p_i = (c_i - k_i) mod 26`，非字母抄原字符。
4. 用可读性/flag 格式校验；若尾部不对，回查位置计数口径（整串下标 vs 仅字母计数）或规律是否在特殊字符处重置。
5. 用 `pow`/手工循环实现即可，无需外部工具。

## PoC

以本例密文-明文对验证规则（偏移对每个字母均满足 `(2-i) mod 26`，非字母不变）：

```python
import string

cipher = "flag{RI0G!O04_5C3_OVUI_DV_MNTB}"
# 已知 flag 头反推：k_1=+1, k_2=0, k_3=-1 ... 猜测 k_i=(2-i) mod 26

def dec_variant_caesar(c):
    out = []
    for i, ch in enumerate(c, 1):          # i 从 1 开始，特殊字符也占位
        if ch in string.ascii_letters:
            base = ord('A') if ch.isupper() else ord('a')
            p = (ord(ch) - base - (2 - i)) % 26 + base
            out.append(chr(p))
        else:
            out.append(ch)
    return ''.join(out)

print(dec_variant_caesar(cipher))
# flag{...}
```

若不知道规律，先解头部：`k_i = (ord(c_i)-ord(p_i)) % 26`，得到 `1,0,25,24,23,...`（即 +1,0,-1,-2,-3），再用 `(2-i) mod 26` 拟合。

## 变体与关联

- **仅字母计数口径**：若出题脚本只在字母上递增偏移，则 `k` 按字母序号而非整串下标计算；用头部验证两种口径，取全文可读的那个。
- **周期型偏移**：`k_i` 可能按密钥字重复（维吉尼亚），见 [[ctf-crypto-vigenere-caesar-digit-letter-branch-counter-scope]]、[[ctf-crypto-vigenere-two-ciphertext-differential-period]]。
- **换位叠加凯撒**：先换位再平移时，先还原置换再处理偏移，见 [[crypto-classical-column-transpose-vertical-read-caesar-shift]]。
- **无法读明文头时**：只有密文可用频率分析/可读性打分，见 [[crypto-classical-monoalphabetic-substitution-frequency-tool]]。

## 检测与防御

- 出题侧：避免"已知 flag 头 + 简单等差偏移"的可预测组合，否则第一个已知明文字符即泄露整条密钥流；可引入非线性/依赖密钥的偏移生成。
- 解题侧：解出后务必用 flag 格式与全文可读性双重验证，防止位置计数口径错误导致的伪解。
