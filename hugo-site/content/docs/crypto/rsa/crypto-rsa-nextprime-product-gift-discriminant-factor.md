---
id: crypto-rsa-nextprime-product-gift-discriminant-factor
title: nextprime 乘积提示分解 RSA：gift=n·nextprime(p)·nextprime(q)，爆破小增量并用判别式恢复 (py−qx) 后 GCD 取因子
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-nextprime-product-hint-discriminant-factor
tags:
- crypto
- rsa
- ctf
- nextprime
- factorization
- discriminant
- gcd
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1127
  verified_at: '2026-12-13T07:14:44+08:00'
  notes: 已对照原文全文核对，gift/n-n判别式与GCD取因子推导成立，小素数演示实测通过并修正示例输出为(1,4,107,101)，无比赛名
url: /docs/crypto/rsa/crypto-rsa-nextprime-product-gift-discriminant-factor/
draft: false
kb_aliases:
- gift = n*nextprime(p)*nextprime(q)
- nextprime 增量爆破
- 判别式分解 n
- py-qx 平方判别
- nextprime 提示 RSA 分解
---

## 一句话结论

RSA 题若泄露 `gift = n · nextprime(p) · nextprime(q)`（n=pq），则 `gift/n = (p+x)(q+y)`，其中 x、y 是 nextprime 的小增量；令 `nn = gift/n − n = py + qx + xy`，对几千范围内枚举 x、y，计算 `C = nn − xy = py + qx` 与判别式 `A = C² − 4xy·n = (py − qx)²`，若 A 是完全平方数 B²，则 `gcd(B + C, n)` 直接给出 p 或 q，随后按常规 RSA 解密。

## 原理

- **提示展开**：`nextprime(p) = p + x`、`nextprime(q) = q + y`，x、y 是超过 p/q 的最小素数间隔。对 1024 位素数，相邻素数间隔通常只有几百到几千，因此 x、y 可以小范围穷举（原文取 1..3000）。
- **代数推导**：
  - `gift / n = (p+x)(q+y) = pq + py + qx + xy = n + py + qx + xy`；
  - 于是 `nn = gift/n − n = py + qx + xy`；
  - 令 `C = nn − xy = py + qx`；
  - `C² − 4xy·n = (py + qx)² − 4pqxy = (py − qx)²`。
- **取因子**：若判别式 A 是完全平方数，取 `B = isqrt(A) = |py − qx|`，则 `B + C = 2·max(py, qx)`；因为 p、q 是大素数且远大于 y、x，`gcd(B + C, n)` 等于 p 或 q（另一个由 n 除得）。原文代码即 `q = GCD(B + C, n); p = n // q`。
- **为什么可行**：x、y 的空间只有 B²（3000²≈9×10⁶ 次轻量整数运算），判别式条件把绝大多数候选快速过滤；找到后分解完成。相比暴力试除 n 的 1024 位因子，代价可以忽略。
- **失败情形**：若素数间隔超过搜索上界、或 gift 的构造不同（如只含单侧 nextprime），需要扩大范围或改用对应公式；若 gcd 结果为 1 或 n 说明该 (x,y) 不是真实增量。

## 触发条件

- 题目给出 `n` 与包含 nextprime 因子的提示（如 `gift = n*nextprime(p)*nextprime(q)`、`gift = nextprime(p)*nextprime(q)` 等可推出 `(p+x)(q+y)` 的形式）。
- n 整除 gift（或 gift/n 为整数），x、y 在可枚举范围内（数千以内）。
- 后续有标准 RSA 密文 c、指数 e，分解后即可求 d 解密。

## 利用步骤

1. 计算 `n_ = gift // n`，确认整除；`nn = n_ − n`。
2. 双重循环枚举 `x in range(1, B+1)`、`y in range(1, B+1)`（原文 B=3000）：`C = nn − x*y`；`A = C*C − 4*x*y*n`；A<0 时该 y 之后无意义，跳出内层。
3. `Bv = isqrt(A)`；若 `Bv*Bv == A`，计算 `g = gcd(Bv + C, n)`；若 `1 < g < n` 即得到因子。
4. 令 `q = g`、`p = n // q`，验算 `p*q == n`；求 `φ=(p−1)(q−1)`、`d=e⁻¹ mod φ`，解密 `m = c^d mod n` 得明文。
5. 若同余式出现负号分支（取到的是 2qx 而非 2py），gcd 仍给出另一个因子，两者对称，无需区分。

## PoC

算法骨架（原文样本 B=3000；下面用小素数演示同一判别式，已本地验证可取出因子）：

```python
from math import gcd, isqrt
from sympy import nextprime

# 小样本演示：p=101, q=107
p, q = 101, 107
n = p * q
gift = n * int(nextprime(p)) * int(nextprime(q))

nn = gift // n - n
for x in range(1, 100):
    for y in range(1, 100):
        C = nn - x * y
        A = C * C - 4 * x * y * n
        if A < 0:
            break
        B = isqrt(A)
        if B * B == A:
            g = gcd(B + C, n)
            if 1 < g < n:
                print(x, y, g, n // g)   # 得到两个因子
                raise SystemExit
# 输出示例：(1, 4, 107, 101) —— 找到的 (x,y) 不必等于真实增量，判别式与 gcd 自洽即可
```

## 变体与关联

- 变体：`gift = n * nextprime(p)` 单侧提示更简单：`gift//n = p + x`，枚举 x 后 `gcd(p+x−x, n)` 即 p；两侧版本需要上面的判别式联立。
- 变体：`prevprime` 同理（增量为负，取绝对值/调整符号）。
- 关联 [[crypto-rsa-consecutive-prime-chain-nextprime-product]]：该卡是 17 个相邻素数链的乘积提示，用 prevprime/nextprime 双向重建链；本卡是 p、q 各自 nextprime 的乘积提示，靠小增量爆破 + 判别式。
- 关联 [[crypto-rsa-fermat-close-prime-factorization]]：p、q 接近时用平方差分解；本卡处理的是"提示中包含 p、q 附近素数"的情形。
- 边界：真实增量超过搜索上界（极端素数间隙）时需扩大 B 或改用 Coppersmith 类方法；若提示被取模/混淆，需要先还原成整数乘积形式。

## 检测与防御

- 出题视角：不要把 nextprime(p) 一类"p 附近素数"的乘积作为提示公开，它把分解问题降为小范围枚举；RSA 密钥生成应使用独立随机大素并避免任何代数关联泄露。
- 解题视角：看到 gift 含 n 的倍数且与 nextprime/prevprime 相关，先做整除剥离，再按 `(p+x)(q+y)` 展开找判别式；小增量假设是这类题的核心突破口。
