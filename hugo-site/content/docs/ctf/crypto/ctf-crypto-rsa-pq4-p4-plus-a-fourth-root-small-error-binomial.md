---
id: ctf-crypto-rsa-pq4-p4-plus-a-fourth-root-small-error-binomial
title: RSA 变体 n=p·q^4 且泄露 p^4+a：四次方根取整误差仅约 a/(4p^3)，小范围爆破还原 p；c≡(s^3+1)^m mod s^5 用二项式一次项直接提取消息
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-pq4-fourth-root-small-error-binomial-message-extraction
tags:
- ctf
- crypto
- rsa
- iroot
- next-prime
- binomial
- multiprime
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1121
  verified_at: '2026-12-13T05:36:52+08:00'
  notes: 已对照原文核对；iroot(p1,4)误差估计、next_prime(p 判定、φ=(p-1)(q-1)q^3、二项式c≡1+m*s^3(mod s^5)推导正确；原文数据独立复算delta=153命中,q为素数,s^e==c1,除法得可读明文；无比赛名/版本/source字段
url: /docs/ctf/crypto/ctf-crypto-rsa-pq4-p4-plus-a-fourth-root-small-error-binomial/
draft: false
kb_aliases:
- n=p*q^4
- p1=p^4+a
- 四次方根爆破
- iroot next_prime 恢复 p
- 二项式展开提取消息
- s^3+1 mod s^5
---

## 一句话结论

当 `n = p·q^4`（p 256 位、q 512 位）并泄露 `p1 = p^4 + a`（a 是约 777 位的随机数）时，直接对 a 爆破不可行，但对 p1 开四次方取整得到的 pp 与 p 只差约 `a/(4p^3)`（约 2^8~2^10，远小于 a 本身）：在几千范围内枚举 `delta` 使 `next_prime(pp − delta)` 命中 p（用 `n % p == 0` 判定）即可分解 n；拿到 `s = pow(c1, d, n)` 后，`c ≡ (s^3+1)^m (mod s^5)` 的二项式展开中 s^6 及以上项被模消掉，`c − 1` 恰好等于 `m·s^3`（当 m < s^2），直接整除 s^3 即得消息。

## 原理

- **为什么开根后误差小**：`(p^4 + a)^{1/4} = p·(1 + a/p^4)^{1/4} ≈ p + a/(4p^3)`。a ~ 2^777、p^3 ~ 2^768，误差只有 2^8~2^10 量级。a 本身是巨数，但四次幂把它放大到与 p^4 同量级，开四次方后只剩微小偏移——所以爆破对象不是 a，而是 `pp − p`。
- **恢复 p 的判定**：`next_prime` 严格大于参数（或等于），因此枚举 `delta` 覆盖 `pp − p + 1` 即可让 `next_prime(pp − delta)` 落到 p；`n % p == 0` 是充分判据（p 为约 256 位素数，碰撞概率可忽略）。
- **分解后的 φ**：`n = p·q^4`，φ(n) = (p−1)(q−1)q^3（q 出现 4 次，欧拉函数乘 q^{4−1}(q−1)）。
- **二项式提取消息**：`c = pow(s^3 + 1, m, s^5)` 即 `c ≡ (1 + s^3)^m (mod s^5)`。展开 `1 + m·s^3 + C(m,2)·s^6 + …`，模 s^5 下所有 s^6 及更高次项为 0，只剩 `c ≡ 1 + m·s^3 (mod s^5)`。由于 c < s^5，且消息 m < s^2（1024 位 s 时 s^2 为 2048 位，远大于 45 字节级 flag），有 `m·s^3 < s^5`，无回绕，`c − 1 = m·s^3` 为精确整数等式，`m = (c − 1) // s^3`（再 % s^6 是防御性写法）。
- **为什么选 s^3+1 与 s^5**：底数只含一个低次项 s^3、模为 s^5，使展开中一次项不被更高项污染；若模是 s^4，连 C(m,2)s^6 也不用考虑，但 s^3 项会与模冲突，因此 s^5 恰好容纳一次项并丢掉二次项。
- 本地复算：由原文 c1、c、n、p1 完整走通——delta=153、q 为素数、`s^e == c1` 成立，`(c−1)//s^3` 直接得到 flag 格式的可读明文。

## 触发条件

- 模数不是两素数之积而是 `n = p·q^4`（多因子/幂次结构），e 为标准值。
- 泄露形如 `p^k + a` 的近似量，且 `a/(k·p^{k−1})` 足够小、可小范围枚举（k 次方根取整后的偏差）。
- 另有 `c1 = s^e mod n` 用于恢复 s，以及 `c = (s^3+1)^m mod s^5` 这类低次结构密文。
- 消息长度满足 `m < s^2`（消息位长小于 2·log2(s)）。

## 利用步骤

1. `pp = iroot(p1, 4)[0]`（整数四次方根向下取整）。
2. 枚举 `delta ∈ [0, 3000)`：`p = next_prime(pp − delta)`，若 `n % p == 0` 命中。
3. `q = iroot(n // p, 4)[0]`，校验 `p·q^4 == n` 且 q 为素数。
4. `φ = (p−1)(q−1)q^3`，`d = inverse(e, φ)`，`s = pow(c1, d, n)`，校验 `pow(s, e, n) == c1`。
5. `m = ((c − 1) // s^3) % s^6`，`long_to_bytes(m)` 得消息。

## PoC

```python
import gmpy2
from Crypto.Util.number import long_to_bytes, inverse

pp = int(gmpy2.iroot(p1, 4)[0])
for delta in range(3000):
    p = int(gmpy2.next_prime(pp - delta))
    if n % p == 0:
        break
q = int(gmpy2.iroot(n // p, 4)[0])
assert p * q**4 == n and gmpy2.is_prime(q)

phi = (p - 1) * (q - 1) * q**3
d = inverse(e, phi)
s = pow(c1, d, n)
assert pow(s, e, n) == c1

m = ((c - 1) // s**3) % s**6
print(long_to_bytes(m))
```

## 变体与关联

- `p^k + a` 通用化：k 次方根误差约 `a/(k·p^{k−1})`，只要该偏差可枚举即可恢复 p；k=2/3/4 的小偏差泄露在 CTF 中常见。
- 低次项提取变体：`(1 + x)^m mod x^r` 形式只保留前 r−1 项，是"从模幂中取线性项"的通用构造；若消息更长可换更大模或拼接多次结果。
- 关联：模数结构异常导致因子易得类题目见 [[ctf-crypto-rsa-ciphertext-gcd-factor-leak]]（gcd 类）、[[ctf-crypto-rsa-noncoprime-common-modulus-iroot-wiener-chain]]（开方+维纳组合）。
- 关联：多因子/幂次模数下 φ 的计算差异见 [[ctf-crypto-rsa-hint-phi-multiple-equivalent-d-composite-q-coppersmith]]。

## 检测与防御

- 出题/实现侧：RSA 模数必须是两个大素数之积且满足标准参数；`p·q^4` 之类的多因子结构破坏安全假设（φ 不同、e 可能不与 φ 互素），并让奇偶/幂次结构泄漏更多代数关系。
- 泄露设计：不要把 `p^k + a`、`(p+a)^k` 一类"近似量 + 小偏差"作为 hint，偏差只要能被 k 次方根+枚举消掉就等于泄漏 p。
- 分析侧：见到 hint 先算 `iroot(hint, k)` 并估计偏差范围；见到 `pow(小结构, m, 小模)` 先做二项式展开判断能提取的项数。
