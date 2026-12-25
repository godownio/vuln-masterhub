---
id: crypto-rsa-key-equations-shared-prime-x-lll
title: 多模数 RSA 密钥方程攻击：共享素数 x 令 e_i·x²≡z_i mod φ_i，LLL 求 x 后 Coppersmith 补全 p
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-key-equations-shared-prime-x-lll
tags:
- rsa
- lattice
- lll
- coppersmith
- multi-modulus
- key-equations
- prime-recovery
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1113
  verified_at: '2026-12-13T03:45:46+08:00'
  notes: 已对照原文全文与3张图核对：图01 e_i≡x^-2·z_i mod phi_i，图02 phi_i=n_i-y_i与4x4格及k1推导，图03双变量Coppersmith仅得p+q-1高位、RealField近似p高位爆8位后一元Coppersmith、gcd(e,p-1)=3开立方；公式与参数界一致。修正PoC两处代码顺序问题：int包裹多项式导致roots调用错误、p4移位后X界变1，改为先取根再int、先存kbits再移位；已同步staging草稿
url: /docs/crypto/rsa/crypto-rsa-key-equations-shared-prime-x-lll/
draft: false
kb_aliases:
- key equations attack
- 共享 x 的 RSA 密钥方程
- 多模数 LLL 求 x²
- e 由小 z 反推的反向密钥方程
- 双变量 Coppersmith 求 p+q
---

## 一句话结论

当密钥生成让多组模数共用同一个较小素数 `x`，并令 `e_i ≡ z_i·(x²)^{-1} (mod φ_i)`（`z_i` 相对模数很小）时，每条 `(n_i, e_i)` 都是一条"密钥方程"：`e_i·x² ≡ z_i - k_i·y_i (mod n_i)`，其中 `y_i = p_i+q_i-1`；把三条方程拼进同一个格做 LLL 可先恢复共享的 `x²`，再用双变量 Coppersmith 求出 `y_i` 的高位，经 `p、q` 的二次方程近似出 `p` 高位，最后一元 Coppersmith 补全 `p` 分解模数；若 `e` 与 `p-1` 不互素（如公因子 3），用 `e/3` 的模逆求 `m³` 再开立方根解密。

## 原理

- **密钥生成方式**：三组 512 位素数对 `(p_i,q_i)` 生成 `n_i`；取 `n=min(n_i)`，令 `x` 为 `[0, n^{3/16}]` 内随机数的下一个素数（约 192 位）；对每组取
  `z_i ∈ [(p-q)/(3(p+q))·x·n^{1/4}, (p-q)/(3(p+q))·x²·n^{1/4}]`，
  `e_i = z_i·(x²)^{-1} mod φ_i`。因此 `x` 与 `z_i` 都比 `φ_i`（约 1024 位）小得多。
- **方程化**：由 `e_i·x² ≡ z_i (mod φ_i)`，记 `φ_i = n_i - y_i`、`y_i = p_i+q_i-1`（约 513 位），展开
  `e_i·x² = z_i + k_i·(n_i - y_i)`，移项得
  `e_i·x² ≡ z_i - k_i·y_i (mod n_i)`。
  未知量规模：`x²` 约 384 位、`z_i` ≤ 约 640 位、`k_i` 约 384 位、`y_i` 约 513 位，全部明显小于 1024 位模数。
- **格构造与 LLL**：取 `M=isqrt(max(n_i))`，基
  `B = [[M,e1,e2,e3],[0,-n1,0,0],[0,0,-n2,0],[0,0,0,-n3]]`。
  用行向量 `(x²,k1,k2,k3)` 左乘得
  `(x²·M, z1-k1·y1, z2-k2·y2, z3-k3·y3)`。
  第一分量约 `2^896`，其余分量不超过约 `2^897`；格行列式约 `M·n1n2n3 ≈ 2^3584`，4 维格的最短向量期望长度正是 `2^896` 量级，因此该向量是格中最短向量，LLL 能稳定找到。约减后第一分量除以 `M` 即得 `x²`，开方并验证素数得 `x`。
- **反推 k1**：最短向量第二分量 `tmp = z1-k1·y1`，而 `e1·x² - tmp = k1·n1`，故 `k1 = (e1·x² - |tmp|) // n1 + 1`（原文 `+1` 处理取整/符号）。
- **双变量 Coppersmith**：在模 `n1` 下 `f(y,z) = e1·x² - (z - k1·y)`，未知 `y=y1`（界约 `2^513`）、`z=z1`（界约 `2^630`），用二元 `small_roots((2^513, 2^630), m=1, d=2)` 求小根。由于两界乘积接近模数，求得的 `y` 只有高位可靠，原文取 `hint = y >> 250`，把低 250 位视为未知。
- **从 p+q 近似到 p 高位**：`p、q` 是 `X²-(p+q)X+n=0` 的两根。已知 `s=p+q-1` 的高位，在 `RealField(2048)` 上解 `x·((hint<<250)-x) = n1` 得到 `p` 的近似值；近似误差使低约 254 位不可信，取最高 256 位，再爆破 8 位得到 264 位已知前缀。
- **一元 Coppersmith 补全 p**：令 `p4 = (p_high<<8)+i` 再左移补零到 512 位，`f(x)=x+p4 (mod n)` 用 `small_roots(X=2^未知位数, beta≈0.4)` 恢复剩余约 248 位，得到完整 `p`，`q=n//p`。
- **为什么成立**：共享的 `x` 把不同模数的同余式耦合到同一个格中，使本来各自"半盲"的方程出现一个远短于随机向量的公共短向量；LLL 解出 `x²` 后，每个模数上就只剩 `(y_i, z_i)` 的双变量小根问题，而 `p、q` 的对称性又把部分 `p+q` 信息转成部分 `p` 信息，最终由 Coppersmith 补全。
- **解密**：`e=8462913` 与 `p-1` 的最大公因子为 3（`gcd(e,φ)≠1`）。取 `d_p=(e/3)^{-1} mod (p-1)`，则 `c^{d_p} ≡ m^{e·d_p} ≡ m³ (mod p)`，再求 `X³-m³` 在模 `p` 下的根即得明文（三个根中按 flag 格式取正确者）。

## 触发条件

- 拿到多组 `(n_i, e_i)`，且题目/源码显示它们由"共享小素数 x + `e_i = z_i·(x²)^{-1} mod φ_i`"方式生成（本题 `k=3`、`d=k/(2(k+1))`、三组模数）。
- `x`、`z_i` 相对模数足够小，使格中公共短向量确为最短；双变量与一元 Coppersmith 的界覆盖实际未知位数。
- `e` 与 `φ` 不互素时，还需 `gcd(e,φ)` 可分解（此处为 3）且能对 `m^t mod p` 求根。
- 仅用于授权测试/竞赛环境与密码学教学。

## 利用步骤

1. 由数据取 `n=min(ns)`、`M=isqrt(max(ns))`，构造上述 4×4 格并 LLL，取最短向量 `line`。
2. `x2 = abs(line[0])//M`；`x = iroot(x2,2)`，断言为素数。
3. `k1 = (e1*x2 - abs(line[1]))//n1 + 1`。
4. 在 `Zmod(n1)` 上定义 `f(y,z)=e1*x2-(z-k1*y)`，用二元 Coppersmith 在界 `(2^513,2^630)` 求 `y`。
5. `hint = y >> 250`；在 `RealField` 解 `x*((hint<<250)-x)-n1=0` 得 `phigh`；取 `p_high=phigh>>256`，对 `i in range(256)` 构造 `p4=(p_high<<8)+i` 并左移补零，一元 Coppersmith（`beta=0.4`）恢复剩余位，得到 `p`，`q=n1//p`。
6. `d_p = inverse(e//3, p-1)`；`m3 = pow(c, d_p, p)`；求 `X³-m3` 在 `Zmod(p)` 的根，逐个 `long_to_bytes` 验证明文字节格式。
7. 用同一方法可解其余模数下的密文，并核对三条密钥方程是否一致。

## PoC

```python
# 需 sagemath + gmpy2；small_roots 用标准一元/二元 Coppersmith 实现
from Crypto.Util.number import *
import gmpy2

n1, n2, n3 = ns
e1, e2, e3 = es
M = isqrt(max(ns))

Ge = Matrix(ZZ, [[M, e1, e2, e3],
                 [0, -n1, 0, 0],
                 [0, 0, -n2, 0],
                 [0, 0, 0, -n3]])
line = Ge.LLL()[0]
x2 = abs(line[0]) // M
x = gmpy2.iroot(x2, 2)[0]
assert isPrime(x)

k1 = (e1 * x2 - abs(line[1])) // n1 + 1

R.<y, z> = PolynomialRing(Zmod(n1))
f = e1 * x2 - (z - k1 * y)
y = int(small_roots(f, (2**513, 2**630), m=1, d=2)[0][0])
hint = y >> 250

R.<X> = PolynomialRing(RealField(2048))
phigh = int((X * ((hint << 250) - X) - n1).roots()[0][0])
p_high = phigh >> 256

p = None
for i in range(2**8):
    p4 = (p_high << 8) + i
    kbits = 512 - p4.bit_length()
    p4 <<= kbits
    R.<X> = PolynomialRing(Zmod(n1))
    r = (X + p4).small_roots(X=2**kbits, beta=0.4, epsilon=0.01)
    if r:
        p = p4 + int(r[0])
        break
q = n1 // p

d_p = inverse(e // 3, p - 1)          # gcd(e, p-1) = 3
m3 = pow(c, d_p, p)
R.<X> = PolynomialRing(Zmod(p))
for root in (X**3 - m3).roots():
    print(long_to_bytes(int(root[0])))
```

说明：PoC 按原文 exp 的最小骨架整理（`small_roots` 为标准 Coppersmith 实现，原文自带一份）；参数界以本题 512 位素数、三组模数为准，其他参数规模需按实际位数调整界。

## 变体与关联

- **方程个数与共享方式**：模组数可多于 3，格维度随之增大；共享量可以是 `x`、`x²` 或其他将 `e_i` 与小 `z_i` 联系起来的函数，只要未知量小到能被 LLL 捞出即可。
- **后续分解路径**：除"双变量 Coppersmith + RealField 近似 + 一元 Coppersmith"外，也可用其他部分 `p+q` 恢复方式（如已知和的二次方程分解）。
- **不互素指数**：`gcd(e,φ)=t>1` 时先解 `m^t` 再开根，细节见 `[[crypto-rsa-e-not-coprime-phi-reduced-inverse-root]]`。
- 关联：`[[crypto-rsa-dual-rsa-lattice-small-d]]`（同样以 `(d,k_i)` 乘格基得短向量的共模/多模数小私钥攻击，未知量与方程不同）、`[[crypto-rsa-common-private-exponent-multiprime-lattice]]`（多模数共享私钥 `d` 的 LLL 攻击）、`[[crypto-rsa-bivariate-coppersmith-two-small-roots]]`（双变量小根求解器用法）、`[[crypto-rsa-known-prime-sum-quadratic-factorization]]`（已知 `p+q`/部分和时分解 `n`）。
- 边界：`x` 或 `z_i` 过大导致短向量不唯一、LLL 约减失败；双变量界不足时只能取到部分高位；`gcd(e,φ)` 过大导致开根不可行。

## 检测与防御

- **构造侧（防御）**：RSA 密钥生成应使用标准流程与随机 `e`（如 65537），不要从共享秘密派生 `e`；确保 `e` 与 `φ` 互素、`z` 类中间量不随模数线性增长，避免多模数之间出现可格化的代数关系。
- **审计侧（检测）**：拿到多组公钥时，检查不同模数之间的指数是否存在小型线性/低次关系，或先假设共享小量构造格并尝试 LLL；对 `gcd(e, φ)` 不为 1 的密钥直接判为异常。
- **竞赛/评估侧**：此类题的关键入口是源码中的 `e = inverse(x^2, f) * z % f` 与 `z` 的界，审题时优先看参数生成而非加密本身。
