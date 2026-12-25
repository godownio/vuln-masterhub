---
id: crypto-classical-vigenere-known-prefix-key-recovery
title: 维吉尼亚密码用已知格式前缀恢复短密钥：按“字母位计数”对齐逐位求位移，非字母不消耗密钥且需与实现一致
type: scenario
domain: crypto
path: crypto/classical
technique: vigenere-known-prefix-key-recovery
tags:
- crypto
- classical
- vigenere
- known-plaintext
- key-recovery
- ctf
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1147
  verified_at: '2026-12-13T11:23:56+08:00'
  notes: 已对照原文全文与3张截图核对：按字母位对齐用已知格式头恢复密钥owccl成立；PoC示例已中性化并复跑验证解密一致
url: /docs/crypto/classical/crypto-classical-vigenere-known-prefix-key-recovery/
draft: false
kb_aliases:
- 维吉尼亚已知明文攻击
- flag 头推密钥
- 短密钥恢复
- 字母位计数对齐
- 已知前缀解维吉尼亚
---

## 一句话结论

当维吉尼亚密码的密钥长度不超过已知明文前缀（如 `flag{` 等固定格式头）覆盖的字母数时，攻击者可以逐位计算 `k_i = (c_i − p_i) mod 26` 直接恢复整段密钥；关键是密钥索引通常只在字母位上推进（数字、下划线、花括号等原样保留且不消耗密钥），因此推导和解密都必须按“字母位计数”对齐，并先确认目标实现的计数规则。

## 原理

- **维吉尼亚的线性结构**：`c_i = (p_i + k_{i mod L}) mod 26`，同一密钥位对所有使用该位的明文字母施加相同位移。已知任一位置的明文即可反推出对应密钥位：`k = c − p mod 26`。
- **已知前缀足够长即可覆盖整个密钥**：若密钥长度 `L ≤` 已知前缀中的字母数，前缀逐位泄露 `k_0…k_{L−1}`，密钥完全恢复；即使 `L` 未知，也可取前缀字母数作为候选周期验证。
- **对齐规则决定成败**：常见实现只对字母加密，非字母（数字、`{}`、`-`、下划线）原样输出且**不推进**密钥索引；也有实现按全部字符推进。两种规则下同一密文推导出的密钥不同，必须先确认实际计数规则；只要已知明文头中的字母位不少于密钥长度，即可完整恢复整段密钥。
- **为什么这比频率分析简单**：CTF/固定格式场景中前缀是公开常量（`flag{` 等格式头、UUID 段结构等），已知明文攻击无歧义；频率分析只在无任何已知明文时才需要。
- 根因：短周期多表替换在已知明文下等价于“每列一个凯撒”，密钥不提供任何未知熵。

## 触发条件

- 密文是可打印字符串、字母大小写保留；明文采用可预测格式前缀（flag 头、固定字段）。
- 密钥长度较短（不超过已知前缀的字母数，或可由多个候选周期间区分）。
- 已知（或能猜测）加密实现中密钥索引是否跳过非字母。
- 能拿到足够长的密文以验证解密结果（可读明文/格式闭合）。

## 利用步骤

1. 观察密文：非字母字符位置通常与明文一致（原样透传），说明非字母不参与加密。
2. 把已知前缀与密文按同一位置对齐，只取双方都是字母的位置，计算位移 `k_i = (ord(c) − ord(p)) mod 26`。
3. 若前缀字母数 ≥ 密钥长度，得到的位移序列即为（循环的）密钥；用第 `L+1` 个已知字母验证周期性。
4. 用该密钥解密全文：遍历密文，遇字母按 `i mod L` 取位移解密并 `i++`，非字母原样输出且不 `i++`；若结果乱码，改用“所有字符都推进”的规则重试。
5. 根据明文格式闭合（`}` 结尾、可读单词）确认密钥正确。

## PoC

```python
def derive_key_shifts(cipher, known, letters_only=True):
    shifts, i = [], 0
    for c, p in zip(cipher, known):
        if letters_only:
            if not (c.isalpha() and p.isalpha()):
                continue
        base_c = ord('A') if c.isupper() else ord('a')
        base_p = ord('A') if p.isupper() else ord('a')
        shifts.append((ord(c) - base_c - (ord(p) - base_p)) % 26)
    return shifts

def decrypt(cipher, shifts, letters_only=True):
    out, i = [], 0
    for ch in cipher:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            out.append(chr(base + (ord(ch) - base - shifts[i % len(shifts)]) % 26))
            i += 1
        else:
            out.append(ch)
            if not letters_only:
                i += 1   # 实现若对非字母也推进密钥索引
    return ''.join(out)

cipher = "thci{oyd94092-g8py-4963-88h6-4hqwfdpbd6e7}"
shifts = derive_key_shifts(cipher, "flag{")       # [14, 22, 2, 2] -> owcc
print(''.join(chr(ord('a') + s) for s in shifts))
print(decrypt(cipher, shifts))
```

```text
解密结果：flag{acb94092-e8bc-4963-88f6-4fcadbbfb6c7}
```

说明：若实现按全部字符推进密钥，把 `letters_only=False` 并让非字母也参与取位移即可；密钥含数字/符号时，位移按目标实现的取值方式（如 `ord(key.upper())-ord('A')`）反推。

## 变体与关联

- 变体：未知密钥长度时，对 `L = 1..字母前缀长度` 逐一假设，用前缀多出的字母验证；结合卡西斯基/重合指数可处理无已知前缀场景。
- 变体：复合密码（数字位凯撒 + 字母位维吉尼亚）需先确定各分支的计数范围，见 [[ctf-crypto-vigenere-caesar-digit-letter-branch-counter-scope]]。
- 关联：[[ctf-crypto-vigenere-two-ciphertext-differential-period]]（无已知明文时用两份同明文密文的差分求周期）；[[crypto-classical-variant-caesar-known-header-shift-progression]]（单表凯撒用已知头定位位移）。
- 边界：密钥长度大于已知前缀字母数时只能恢复部分密钥位，需频率分析补齐；前缀中非字母对不提供信息；实现若对非字母也推进或对大小写特殊处理，需按实际规则重新对齐。

## 检测与防御

- 防御：不要用短周期维吉尼亚（尤其短随机密钥）保护可预测格式的数据；需要强加密时使用带 nonce 的现代 AEAD。
- 防御：避免在密文开头暴露已知明文结构（加随机前缀/盐，或使用全量加密而非逐字符替换）。
- 检测（CTF/教学侧）：密文与 `flag{` 等格式头对位即可反推密钥，属于已知明文攻击的典型形态。
