---
id: crypto-rsa-per-char-unknown-exponent-known-prefix-brute
title: 逐字符 RSA 未知公钥指数：用已知明文前缀爆破 e 后建字符密文表解码
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-per-char-unknown-e-known-prefix-bruteforce
tags:
- rsa
- unknown-exponent
- per-character
- known-prefix
- bruteforce
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-13'
verification:
  verified_by: V1098
  verified_at: '2026-12-13T00:38:25+08:00'
  notes: 已对照原文small_e_plus与真签到两题核对；逐字符ord^e加密、已知首字符遍历e、字符表查回均与原文两段exp一致，e范围与爆破可行性描述属实
url: /docs/crypto/rsa/crypto-rsa-per-char-unknown-exponent-known-prefix-brute/
draft: false
kb_aliases:
- 逐字符 RSA 爆破 e
- 已知前缀定指数
- ord(m)^e 字符密文表
- c_list 每字符加密
- 未知 e 明文前缀匹配
---

## 一句话结论

题目把 flag 每个字符单独做 RSA（`c_list = [pow(ord(m), e, n) for m in flag]`）且 e 未知但范围有限时，不需要分解 n：利用已知的明文前缀（如 flag 格式首字符）在候选 e 上做一次匹配 `pow(ord(prefix), e, n) == c_list[0]` 即可确定 e，随后对每个密文在可打印字符集里建“字符→密文”映射并逐位查表，还原整个明文。

## 原理

- 逐字符加密让每个明文字符独立产生一个密文：`c_i = ord(m_i)^e mod n`。字符空间只有可打印 ASCII（约 95 个），e 与 n 固定，则映射 `ch → ch^e mod n` 是确定性的。
- e 未知但没有参与其他未知量时，可以用已知明文做“加密侧匹配”：对候选 e 计算已知首字符的密文，与 `c_list[0]` 比较即得真实 e；比解密侧遍历（需要 φ(n)，而 n 未必能分解）更直接。
- e 确定后，对每个 `c_i` 枚举可打印字符并计算 `pow(ord(ch), e, n)` 比对即可；每个字符最多约 95 次模幂，整段 flag 的代价可忽略。
- 若 e 的范围较大（例如 2..10^8），逐个候选做一次模幂仍然可行（Python/gmpy2 百万级模幂可在可接受时间内完成）；也可先试常见值 3/17/65537，再用前缀匹配确认。
- 该攻击不依赖 n 的分解，只依赖“e 空间可枚举 + 明文有已知前缀或字符集约束”；若明文前缀未知，仍可用“所有密文都能在可打印字符映射中找到”作为联合约束筛选 e。

## 触发条件

- 加密方式为逐字符 RSA，密文以列表形式给出，n、e 未知或 e 未知。
- e 在可枚举范围内（常见几十到上亿），或能先猜常见值。
- 已知明文前缀（flag 头）或明文限定在可打印字符集。
- n 足够大且每个字符的 `ord(ch)^e < n` 或正常模约减均可（本攻击只做等值匹配，不要求小于 n）。

## 利用步骤

1. 确认密文列表长度与明文长度一致、每项对应一个字符的模幂。
2. 选定已知前缀字符（如 `f` 或题目给定格式的首字符），遍历候选 e，匹配 `pow(ord(prefix), e, n) == c_list[0]`。
3. 用命中的 e 构建可打印字符映射：`{pow(ord(ch), e, n): ch}`。
4. 按顺序查表还原每个 `c_i`，拼接得到明文；对未命中的密文扩大字符集（含换行、不可打印字节等）。
5. 若 e 范围未知，先试常见指数，再用“所有密文均可映射到可打印字符”的联合约束反推。

## PoC

```python
import string

n = ...          # 题目给定
c_list = [...]   # 每个字符一个密文
prefix = 'f'     # 已知明文首字符

# 1) 用已知前缀确定 e
for e in range(1000, 2001):          # e 范围按题目调整；大范围可先试 3/17/65537
    if pow(ord(prefix), e, n) == c_list[0]:
        break

# 2) 建字符→密文映射并逐位还原
table = {pow(ord(ch), e, n): ch for ch in string.printable}
flag = ''.join(table[c] for c in c_list)
print(flag)
```

## 变体与关联

- 变体：e 范围很大时用 baby-step giant-step 求 `g^e ≡ c_0 (mod n)` 的离散对数，把 O(range) 降为 O(sqrt(range))；n 很小时也可直接分解。
- 变体：已知明文后缀、固定格式（如 `flag{...}`）同样可作为匹配约束；多个已知字符可交叉验证 e。
- 关联：[[ctf-crypto-rsa-unknown-e-rail-fence-filter]]（未知 e 但已知 p、q，走解密+字符集过滤的另一条路）、[[crypto-rsa-e3-small-plaintext-integer-cube-root]]（小指数逐字符密文的整数开根解法）。
- 边界：e 空间过大且 n 无法分解时枚举不可行；明文含非可打印字节时需扩展字符集；若每个字符加密前有随机填充，则同一字符密文不固定，映射法失效。

## 检测与防御

- 逐字符 RSA 是不安全的自造方案：相同字符产生相同密文，天然可做字符频率/字典攻击；应使用标准 RSA-OAEP 或混合加密（RSA 加密对称密钥 + AEAD）。
- e 必须使用 65537 等公开固定值，不应保密；保密指数不构成安全边界。
- 审计加密代码时检查是否存在 `pow(ord(m), e, n)`、逐字节循环加密等模式，以及是否把明文长度泄露为密文个数。
