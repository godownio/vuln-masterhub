---
id: crypto-rsa-phi-quadratic-poly-lattice-factorization
title: φ=(p²+p+1)(q²+q+1) 变体 RSA：k·(s²+(n+1)s+n²−n+1)+1≡0 (mod e) 的多变量格攻击恢复 k 与 p+q 分解 n
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-phi-quadratic-poly-lattice-factorization
tags:
- crypto
- rsa
- variant
- lattice
- coppersmith
- multivariable
- lll
- factorization
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1148
  verified_at: '2026-12-13T11:14:42+08:00'
  notes: 已对照原文核对：phi=(p^2+p+1)(q^2+q+1) 展开为 s^2+(n+1)s+n^2-n+1、f=x(y^2+(n+1)y+n^2-n+1)+1、m=4 t=2 X=2^469 Y=2*sqrt(2n)、attack 返回 k 与 p+q 后 s^2-4n 开方分解、good_power 解密均一致；本轮将骨架 return 改为补全标记；未复跑 LLL
url: /docs/crypto/rsa/crypto-rsa-phi-quadratic-poly-lattice-factorization/
draft: false
kb_aliases:
- phi=p^2+p+1 乘 q^2+q+1
- RSA 变体 phi 约等于 n 平方
- p=a^2+3b^2 素数生成
- 多变量 Coppersmith 分解 n
- 恢复 k 与 p+q
- e 约为 n^2 的 RSA
---

## 一句话结论

对使用群指数 `φ=(p²+p+1)(q²+q+1)`（p、q 为满足 p≡1 (mod 3) 且可写成 `a²+3b²` 的素数）且 `e·d ≡ 1 (mod φ)` 的 RSA 变体，把 φ 写成 `s=p+q` 的二次式 `φ = s² + (n+1)s + (n²−n+1)`，由 `e·d−1=kφ` 得 `f(k,s) = k·(s²+(n+1)s+n²−n+1) + 1 ≡ 0 (mod e)`；在 `k` 与 `s` 的小根界内用多变量 Coppersmith（Howgrave-Graham 移位 + LLL + 结式）解出 `(k, p+q)`，再由 `s²−4n` 开方得到 p、q，最后用 φ 求 d 并在变体群运算中解密。

## 原理

- **变体与群指数**：题目用 `get_good_prime` 生成 512-bit 素数：随机 `a、b`，要求 `b % 3 != 0`、`p = a² + 3b²` 为素数且 `p ≡ 1 (mod 3)`；群指数取 `φ = (p²+p+1)(q²+q+1)`（三次剩余/分圆结构对应的群阶），`e = d⁻¹ mod φ`，`d` 只有 250 bit。注意 `φ ≈ p²q² = n²`，因此 `e` 的位数约为 n 的两倍（本例 e 约 2048 bit、n 1024 bit），这是识别该变体的强特征。
- **φ 展开成 p+q 的二次式**：设 `s = p+q`、`n = pq`，则
  `(p²+p+1)(q²+q+1) = n² + n·s + (s²−2n) + n + s + 1 = s² + (n+1)·s + (n²−n+1)`。
- **密钥方程变成小根问题**：`e·d − 1 = k·φ`，且 `k < d`（因 `e < φ`）。两边模 e 得
  `k·(s² + (n+1)s + n²−n+1) + 1 ≡ 0 (mod e)`，即 `f(x,y) = x·(y²+(n+1)y+n²−n+1) + 1` 在 `(x,y)=(k,s)` 处模 e 为零。
- **为什么能用多变量 Coppersmith**：`k` 与 `s` 相对 e 都很小（s ≈ 2√n，k < d），属于二元小根问题。按 Howgrave-Graham 构造移位多项式 `x^{i−k}·y^{j−2k}·f^k·e^{m−k}`（第一组 j 取 `2k..2k+1`，第二组 j 取更高次），把单项式系数乘以界 `X^i·Y^j` 建成整系数格，LLL 约减后取两条短向量还原成两个独立整系数多项式，用结式消去一个变量即可解出 `s=p+q` 与 `k`。参数 `m`、`t` 控制格维数与界，本例取 `m=4, t=2`，界 `X=2^469`（k）、`Y=2·√(2n)`（s），并可用「删除无帮助向量」剪枝降低维数。
- **分解与解密**：`p,q = (s ± √(s²−4n))/2`，验证 `p·q=n`；由 φ 求 `d = e⁻¹ mod φ`，在题目的自定义群运算（`good_power(c, d, n)` 一类）中解密得到明文。`k` 的界可按 `d` 的位长调整，失败时增大 m/t 或重估 X、Y。

## 触发条件

- RSA 变体：`φ=(p²+p+1)(q²+q+1)`，可从题目源码的素因子生成（`p=a²+3b²`、`p≡1 mod 3`）与 φ 表达式识别；`e·d ≡ 1 (mod φ)`，`d` 相对 φ 较小；
- 公钥 `(n,e)` 中 `e` 的位长约为 n 的两倍（φ≈n²）；
- 有 Sage（多项式环、LLL、结式）可运行多变量 Coppersmith；
- 有至少一组密文或只需恢复私钥完成挑战。

## 利用步骤

1. 从题目代码识别变体：确认 φ 的表达式与 `p=a²+3b²` 生成方式，计算 `e.bit_length()` 与 `n.bit_length()`（约 2:1）。
2. 选择界：`Y = 2·isqrt(2n)` 覆盖 `s=p+q`；`X` 按 `d` 的位长取（本例 `2^469`）。
3. 构造 `f = x·(y²+(n+1)y+n²−n+1) + 1`，按 m、t 生成移位多项式，建格并 LLL。
4. 取两条短向量重建整系数多项式，对 y（或 x）求结式，解根得 `(k, s)`；用 `s²−4n` 是否为完全平方验证。
5. 计算 `p、q` 并验证 `p·q=n`；`φ=(p²+p+1)(q²+q+1)`，`d=e⁻¹ mod φ`。
6. 按题目自定义群运算用 d 解密（如 `good_power(c, d, n)`），解出明文。

## PoC

```python
# Sage；f 的根为 (k, s) 且 f ≡ 0 (mod e)
def attack(N, e, m, t, X, Y):
    R.<x, y> = PolynomialRing(ZZ)
    f = x*(y*y + (N+1)*y + (N*N - N + 1)) + 1
    gg = []
    for k in range(m + 1):
        for i in range(k, m + 1):
            for j in range(2*k, 2*k + 2):
                gg.append(x^(i-k) * y^(j-2*k) * f^k * e^(m-k))
    for k in range(m + 1):
        for i in range(k, k + 1):
            for j in range(2*k + 2, 2*i + t + 1):
                gg.append(x^(i-k) * y^(j-2*k) * f^k * e^(m-k))
    # 1) 收集 gg 的单项式，按系数*X^i*Y^j 建整系数格
    # 2) 可选 helpful_only 剪枝，然后 BB = BB.LLL()
    # 3) 取两条短向量重建整数多项式 p1、p2，resultant(p1,p2,y) 求根得 s，
    #    回代得 k（完整实现为标准 Howgrave-Graham：单项式排序 + 系数矩阵 + 结式）
    raise NotImplementedError("补全 LLL 与结式后返回 (k, s)")

k, s = attack(N, e, 4, 2, 1 << 469, 2 * isqrt(2 * N))
p, q = (s + isqrt(s*s - 4*N)) // 2, (s - isqrt(s*s - 4*N)) // 2
assert p * q == N
phi = (p*p + p + 1) * (q*q + q + 1)
d = inverse_mod(e, phi)
# m = good_power(c, d, N)  # 题目自定义群运算解密
```

## 变体与关联

- 同变体在 `d` 更小时可直接用连分数攻击（对 `e/n²` 取收敛恢复 `k/d` 与 φ），见 [[crypto-rsa-phi-quadratic-en2-continued-fraction]]；本卡的格攻击不依赖 `d` 落在 Wiener 界内。
- 标准 RSA 的小 `d` 格攻击见 [[crypto-rsa-boneh-durfee-small-private-exponent]]；本卡的区别是模数替换为 φ≈n² 的多项式结构，多项式为 `k·φ(s)+1` 而非 Boneh-Durfee 的 `1+x(A+y)`。
- 当隐藏模数只能近似为 `n^k` 时，可参考 [[crypto-rsa-matrix-rsa-hidden-phi-n4-boneh-durfee]] 的「以 n^k 近似 φ」思路。
- 边界：若 `d` 不小或 φ 结构不同，多变量格可能无解；`k` 的界估计过小会导致 LLL 短向量不含目标根，需按 `d` 的实际位长放大 X 并增大 m/t。

## 检测与防御

- 设计层面：不要自定义「φ 为 p、q 多项式」的 RSA 变体并配小私钥 d；公钥 e 的位数约为 n 的两倍本身就会暴露 φ 的量级，配合多项式结构可被格方法分解。
- 参数层面：若必须使用该变体，d 应与 φ 同量级并避免 `e ≈ n²` 的明显特征；素数生成不要引入 `p=a²+3b²`、`p≡1 mod 3` 这类可识别约束。
- 审计视角：CTF/代码审计中看到 `phi=(p**2+p+1)*(q**2+q+1)` 或 `e` 远大于 n，优先尝试本卡的二元小根格攻击或连分数攻击，而不是 Fermat/常规分解。
