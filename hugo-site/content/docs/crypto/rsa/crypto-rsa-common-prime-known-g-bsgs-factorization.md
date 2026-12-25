---
id: crypto-rsa-common-prime-known-g-bsgs-factorization
title: Common Prime RSA 已知 g：把 (n−1)/2g 写成 βu+v，用 BSGS 低 44 位匹配定位 c=⌊(a+b)/β⌋，再解 x+y 与 xy 恢复 p=βa+1、q=βb+1
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-common-prime-known-g-bsgs-factorization
tags:
- rsa
- common-prime
- bsgs
- factorization
- known-g
- weak-keygen
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1132
  verified_at: '2026-12-13T08:01:27+08:00'
  notes: 已对照原文与图01/02/04核对公式与BSGS脚本；低44位掩码与原文一致；未对真实题目实例复跑（confidence medium）
url: /docs/crypto/rsa/crypto-rsa-common-prime-known-g-bsgs-factorization/
draft: false
kb_aliases:
- Common Prime 已知 g 分解
- n-1=2gh 利用
- 2gab+a+b
- BSGS 分解共因子素数
- 共因子素数 低比特匹配
---

## 一句话结论

当 RSA 素数按 `p = 2ga+1`、`q = 2gb+1` 生成且 `g` 已知（但 `a,b` 未知）时，由 `n−1 = 2g·(2gab+a+b)` 可把 `s = (n−1)/(2g) = βab + a + b`（`β = 2g`）写成 `s = βu + v`：此时 `c = ⌊(a+b)/β⌋` 满足 `u = ab + c`、`a+b = v + cβ`，且 `c` 被 `√n` 夹在一个很小的区间内；用 `b0 = 2^β mod n` 做 BSGS，以两路幂值低 44 位一致定位 `c`，解出 `a+b = v + cβ` 与 `ab = u − c` 的二次方程即可恢复 `p, q` 并解密。

## 原理

- **结构展开**：`n = (2ga+1)(2gb+1) = 4g²ab + 2g(a+b) + 1`，所以 `n−1 = 2g·h`，`h = 2gab + a + b`。令 `β = 2g`，则 `s = (n−1)/β = βab + a + b`——这一步把“两个未知素数”化成“未知数 `a,b` 的对称式”。
- **拆成 u、v**：`s = βu + v`，其中 `u = ⌊s/β⌋ = ab + ⌊(a+b)/β⌋`，`v = s mod β = (a+b) mod β`。记 `c = ⌊(a+b)/β⌋`，则得到两个只含 `a+b` 与 `ab` 的等式：`a+b = v + cβ`、`ab = u − c`。
- **c 的范围很小**：`a ≈ p/β`、`b ≈ q/β`，故 `a+b ≈ (p+q)/β ≈ 2√n/β`，`c ≈ 2√n/β²`。原文参数（g 为 500 位素数、a,b 为 523–524 位随机数、n 约 2048 位）下 `c` 只有约 2^23 量级，`√n/β` 的上下界（`(2√n−v)/β` 与 `(3√(2n)−v)/(2β)`）把搜索区间压到 `≈2^23`，区间长度的平方根 `D = ⌊√(right−left)⌋` 仅几千步。
- **BSGS 定位 c**：取 `b0 = 2^β mod n`（`β = 2g`），baby 步枚举 `b0^(left+iD)`、giant 步枚举 `b0^(u−j)`，比较两值 `mod n` 后的低 44 位；真实 `c` 处两路幂值的低 44 位一致（原文脚本以此命中），而随机碰撞概率约 `2^-44`，在 `D+1` 的两轮枚举量级下可忽略。命中后 `c = left + iD + j`。
- **解二次方程恢复因子**：已知 `x+y = v + cβ`、`xy = u − c`，则 `x−y = √((x+y)² − 4xy)`，`a = (x+y + (x−y))/2`、`b = (x+y − (x−y))/2`，于是 `p = βa + 1`、`q = βb + 1`；校验 `p·q = n` 后按常规 RSA 求 `d = e⁻¹ mod φ(n)` 解密。
- **与 McKee–Pinch rho 路线的区别**：本目录另一张 Common Prime 卡处理 `g ≈ n^0.49`（p−1、q−1 共享接近一半位长的因子）的形况，用 `x^(n−1)+3` 的改进 Pollard rho；本卡是 `g` 明显小于 √n（原文 g 500 位、n 约 2048 位，λ≈0.24）且 **g 已知** 的情形，走代数化简 + BSGS，两种参数区制与算法均不同。
- **边界**：原文对该 BSGS 低 44 位一致的严格数论解释较简略（只给出公式与脚本），本卡按推导主线与可运行的脚本整理；复现时按实际参数校验 `p·q = n`。若 `g` 未知或 `a+b` 相对 β 的倍数 c 很大，该方法需回到格或 rho 路线。

## 触发条件

- RSA 结构为 `p = 2ga+1`、`q = 2gb+1`，且 `g` 已知（题目直接给出或从生成脚本可得）。
- `a、b` 相对 `β = 2g` 的倍数 `c = ⌊(a+b)/β⌋` 足够小，使 `c` 的区间长度平方根可枚举（原文约 2^11 级）。
- 有 `n, e` 与密文；可进行任意精度幂模与开方（Python/gmpy2 即可）。

## 利用步骤

1. 计算 `β = 2g`、`s = (n−1)//β`、`u = s//β`、`v = s%β`。
2. 用 `√n` 估计 `c` 的上下界：`left = (2·isqrt(n)//β − 2 − v)//β`、`right = (3·isqrt(2)·isqrt(n)//(2β) − 2 − v)//β`，取 `D = isqrt(right − left)`。
3. BSGS：`b0 = pow(2, β, n)`；baby 步 `b0^left · (b0^D)^i mod n`，记录低 44 位到字典；giant 步从 `b0^u` 开始每次乘 `b0⁻¹`，用同样低 44 位查表；命中得到 `c = left + iD + j`。
4. 解方程：`xy = u − c`、`x+y = v + cβ`，`t = isqrt((x+y)² − 4xy)`，`a = (x+y+t)//2`、`b = (x+y−t)//2`。
5. 还原 `p = βa + 1`、`q = βb + 1`，校验 `p·q == n`，计算 `d = inverse(e, (p−1)(q−1))` 解密 flag。

## PoC

```python
from Crypto.Util.number import long_to_bytes, inverse
from gmpy2 import iroot

beta = 2*g
s = (n - 1) // beta
u, v = s // beta, s % beta

left  = (2*int(iroot(n, 2)[0]) // beta - 2 - v) // beta
right = (3*int(iroot(2*n, 2)[0]) // (2*beta) - 2 - v) // beta
D = int(iroot(right - left, 2)[0]) + 1

b0 = pow(2, beta, n)
dic = {}
base = pow(b0, left, n)
diff = pow(b0, D, n)
for i in range(D + 1):
    dic[base & 0xfffffffffff] = i
    base = base * diff % n

base = pow(b0, u, n)
inv = inverse(b0, n)
for j in range(D + 1):
    if base & 0xfffffffffff in dic:
        c = left + dic[base & 0xfffffffffff] * D + j
        xy = u - c
        x_y = v + c * beta
        t = int(iroot(x_y * x_y - 4 * xy, 2)[0])
        a, b = (x_y + t) // 2, (x_y - t) // 2
        p, q = beta * a + 1, beta * b + 1
        if p * q == n:
            d = inverse(e, (p - 1) * (q - 1))
            print(long_to_bytes(int(pow(enc, d, n))))
    base = base * inv % n
```

## 变体与关联

- 同族参数区制：`g ≈ n^0.49` 的 Common Prime 用 `x^(n−1)+3` 改进 Pollard rho，见 [[crypto-rsa-common-prime-pollard-rho-shared-factor]]。
- 其他 p+q / p−q 型 hint：`hint = n + noise·(p+q+noise)` 的小噪声分解见 [[crypto-rsa-noise-hint-p-plus-q-factorization]]。
- 变体：`g` 未知时可先恢复 g（g 整除 n−1 且与 φ 相关），或用格方法；`a,b` 很小时 rho 路线更直接。
- 边界：BSGS 字典用 44 位掩码；若区间更大需增大掩码位或换格方法。

## 检测与防御

- 防御：RSA 素数生成使用标准随机大素数（`getPrime` 直接生成 p、q），不要采用 `p = 2ga+1` 这类带公共大因子且泄露 g 的结构；`g` 必须保密且远大于 `n^{1/4}` 量级并不能单靠保密兜底。
- 检测：密钥参数中若 `gcd(p−1, q−1)` 异常大或 `(n−1)/(2g)` 可被小范围 BSGS 命中，即为弱密钥信号；公钥审计可对 Common Prime 结构做筛查。
