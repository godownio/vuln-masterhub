---
id: ctf-crypto-flag-digits-only-mod-p-lattice-bkz-recovery
title: flag 仅由数字字符组成且只泄露 flag mod p：按 '0' 居中、base-256 权重构格 BKZ 恢复数字串
type: scenario
domain: ctf
path: ctf/crypto
technique: digits-only-flag-mod-p-lattice-bkz
tags:
- ctf
- crypto
- lattice
- bkz
- lll
- modular
- digit-constraint
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1060
  verified_at: '2026-12-11T03:04:32+08:00'
  notes: 已对照原文通读并数值复核：原文答案88字节flag对p取模等于c且数字均属p的字符集，length=80与格参数一致；BKZ未本地重跑仅作构造与答案级验证
url: /docs/ctf/crypto/ctf-crypto-flag-digits-only-mod-p-lattice-bkz-recovery/
draft: false
kb_aliases:
- EZ_Fermat_bag_PRO
- 数字 flag 格
- flag mod p 恢复
- 小数字向量 BKZ
- base-256 数字权重
---

## 一句话结论

flag 长度固定、前后缀已知且中间每个字符都是数字 `0-9`，而题目只给出 `c = bytes_to_long(flag) mod p` 与 p 时，可把每个字节写成 `'0' + d_i`（d_i∈[0,9]），按 base-256 权重 `256^i` 构造格并 BKZ，约减出前 length 个分量绝对值都小于 10、倒数第二分量为约定权重的短向量，即可还原数字串；本质是把“数字字符集 + 模 p 同余”转成小系数向量问题。

## 原理

- flag 的字节结构：`flag = prefix·256^{L+1} + body·256 + suffix`，其中 `body = Σ d_i·256^i`（i=0 为最低位，L 为 body 长度）。已知 prefix/suffix 时先做减法并乘 `256⁻¹ mod p`，得到 `c' ≡ Σ d_i·256^i (mod p)`。
- 数字约束：每个 d_i ∈ [48,57]，居中为 `e_i = d_i - 48 ∈ [0,9]`；把常数 `48·Σ256^i` 从 c' 中减掉，问题变成“求很小的 e_i 使 `Σ e_i·256^i ≡ c'' (mod p)`”。
- 格构造（示意）：前 L 行 `(1, 0, ..., 0, 256^i)` 表示每个数字位；一行 `(0,...,0, K, -c'')` 与一行模数行 `(0,...,0, p)` 吸收模 p 关系；把所有行的最后一列乘 p 缩放。目标短向量形如 `(e_0,…,e_{L-1}, K, ·)`，各坐标都很小。
- 约减后筛选：某行前 L 个分量绝对值全部 <10 且倒数第二分量等于约定值（示例为 5）时，该行前 L 个分量（反向）即 body 的各位数字。

## 触发条件

- flag 的字符集受限且已知（如全数字，或小写字母等可居中编码的集合）。
- 只有 `flag mod p` 泄露，flag 本身大于 p。
- flag 长度与前缀/后缀已知或可枚举。
- 有 SageMath 的 BKZ。

## 利用步骤

1. 按已知前后缀从 c 中减去对应字节，并乘 `256⁻¹ mod p`，得到 body 的模 p 表示。
2. 对每个位置 i 减去 `48·256^i`（把数字居中到 0），累积到常数项 c''。
3. 构造 (L+2)×(L+2) 格并 `BKZ`（block size 依维度调整）。
4. 遍历约减结果：前 L 分量绝对值 <10 且特定分量等于权重时读出数字，`chr(48+abs(d))` 拼回 body，加上前后缀。
5. 用 `bytes_to_long` 校验与 c 的一致性。

## PoC

```python
# sage
c = (c - 256**(len(suffix)+length)*bytes_to_long(prefix) - bytes_to_long(suffix)) * inverse(256, p) % p
L = Matrix(ZZ, length + 2, length + 2)
for i in range(length):
    L[i, i] = 1
    L[i, -1] = 256**i
    c -= 256**i * 48
L[-2, -2] = 5
L[-2, -1] = -c
L[-1, -1] = p
L[:, -1:] *= p
res = L.BKZ()
for v in res[:-1]:
    if abs(v[-2]) == 5 and all(abs(j) < 10 for j in v[:-2]):
        print(''.join(chr(48 + abs(j)) for j in v[:-2][::-1]))
```

## 变体与关联

- 变体：字符集为小写字母时以 'a' 居中、每字节偏移 <26；纯二进制位则等价于已知格式的子集和。
- 变体：flag 含已知分隔符时先切开、分段建格，减小维度。
- 关联：[[ctf-crypto-subset-sum-known-prefix-lll-cvp]]（已知格式前后缀的子集和 CVP）、[[ctf-crypto-lll-polynomial-small-coeff-evaluation-recovery]]（小系数向量恢复的一般思路）、[[ctf-crypto-rsa-fermat-little-theorem-polynomial-exponent-gcd]]（同题前半：先由 2^{f(p,q)} 分解 n 得到 p）。
- 差异：本卡的约束是“逐字节数字字符集 + flag 对 p 取模”，用 base-256 权重和居中偏移构格，而不是子集和的 0/1 位。

## 检测与防御

- 不要把“受限字符集的明文对模数取模”的结果直接输出；应使用哈希/加密并配合随机化。
- 若业务确需校验，使用带密钥的 MAC 而非裸模运算。
- CTF 出题侧：数字 flag 的格题需要足够的长度与维度让 BKZ 稳定出解。
