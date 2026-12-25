---
id: crypto-rsa-additive-hidden-small-e-lowbits-coppersmith-franklin-reiter
title: RSA 密文加性隐藏小 e：c3 低 128 位清零 + Coppersmith 小根恢复 e，再 Franklin-Reiter 解仿射相关消息
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-additive-hidden-small-e-lowbits-coppersmith
tags:
- crypto
- rsa
- coppersmith
- small-roots
- hidden-exponent
- franklin-reiter
- related-message
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1094
  verified_at: '2026-12-12T22:12:26+08:00'
  notes: 已对照原文及题给密文核对：e1、ccc3低128位清零、(ccc3+x)^5-c2^7的small_roots参数、cc1除e^2835、FR gcd均一致；本机用多项式GCD按原文i==88复算成功并还原出与原文一致明文flag{2404dcef-...}，确认回绕位按LSB字节下标88（256^i权重）写法成立
url: /docs/crypto/rsa/crypto-rsa-additive-hidden-small-e-lowbits-coppersmith-franklin-reiter/
draft: false
kb_aliases:
- 隐藏小指数 e
- c3 = m^a + e
- 低 128 位清零 Coppersmith
- 加性隐藏 e 恢复
- Franklin-Reiter 解相关消息
---

## 一句话结论

当 RSA 题把 128-bit 小指数 `e` 以加法藏在密文 `c3 = m2^a + e` 中，并另给 `c2 = m2^b` 满足 `a·5 = b·7`（同余关系可对齐幂次）时，先把 `c3` 的低 128 位清零构造 `(c3' + x)^5 ≡ c2^7 (mod N)`，用 Coppersmith 小根求出 `m2^a` 与 `e`；再除掉 `c1` 中的 `e^a`，用 Franklin-Reiter 在 `m2 = m1 + 已知字节偏移常量` 下恢复 `m1`。

## 原理

- **隐藏指数**：题目给出 `c2 = m2^2025 mod N`、`c3 = m2^2835 + e`（`e` 为 128-bit 素数、未公开）、`c1 = (m1·e)^2835 mod N`。直接求 `e` 无从下手，但 `2025·7 = 2835·5 = 14175`，所以 `c2^7 ≡ m2^14175 ≡ (m2^2835)^5 (mod N)`。
- **清零低位制造小根**：令 `X = m2^2835 mod N`，`c3 = X + e`（`X < N`、`e < 2^128`）。取 `c3' = (c3 >> 128) << 128`（低 128 位清零），则 `c3'` 与 `X` 的差 `x0 = X − c3'` 满足 `|x0| < 2^128`；于是 `x0` 是多项式 `f(x) = (c3' + x)^5 − c2^7 mod N` 的小根。用 Sage `f.small_roots(X=2^128, beta=0.4, epsilon=0.02)` 求出 `x0` 后，`X = (c3' + x0) mod N`，`e = c3 − X` 即被恢复。
- **为什么成立**：`e` 只有 128 bit，而 `N` 为 1024 bit，清零低 128 位后“未知偏移”的相对规模很小；幂次关系把两组密文对齐到同一个未知量 `X`，一元 Coppersmith 因此可解。原文通过该步骤直接得到 128-bit 的 `e`。
- **相关消息关系**：`m2` 由 `m1` 逐字节 `(byte + 3) mod 128` 得到，因此 `m2 = m1 + bb`，`bb` 是可预先算出的常量——普通字节 `delta = +3·256^i`；值 ≥125 的字节会回绕（如 `}`=125 → 0），差值变为 `−125·256^i`。
- **Franklin-Reiter 收尾**：`cc1 = c1 · (e^2835)^{-1} mod N = m1^2835`；对 `x^2835 − cc1` 与 `(x + bb)^2835 − X` 在 `Z_N[x]` 上求多项式 GCD，得到 `x − (m1 mod N)`。若 `m1 > N`（flag 长度超过模数位宽时常见），对 `m1 + i·N` 小范围枚举并按 `flag{` 特征筛选即可还原完整明文。

## 触发条件

- 同模数 `N` 下给出多条密文，其中一条为“幂值 + 小参数”的加法形式，且指数间存在可配平的整数倍关系（如 `a·5 = b·7`）。
- 隐藏参数（`e`）位宽远小于 `N`，低位置零后未知偏移满足 Coppersmith 小根范围。
- 两段明文之间存在已知的仿射关系（逐字节加减常数并处理回绕），且无随机填充。
- 使用 Sage 的 `small_roots` 与多项式 GCD；指数不宜过大，否则 GCD 计算量高。

## 利用步骤

1. 整理 `N、c1、c2、c3`，发现 `c3` 比 `c2` 的幂次关系多出一个 128-bit 加法项；配平幂次：`c2^7 = (m2^2835)^5`。
2. `ccc3 = (c3 >> 128) << 128`，构造 `f(x) = (ccc3 + x)^5 − c2^7 mod N` 并 `monic()`，`small_roots(X=2^128, beta=0.4, epsilon=0.02)` 求小根 `x0`。
3. `X = (ccc3 + x0) mod N`，`e = c3 − X`；由此 `cc1 = c1 · inverse(e^2835, N) mod N = m1^2835`。
4. 计算字节偏移常量 `bb`（逐字节 +3，`}` 字节按 −125 修正），对 `x^2835 − cc1` 与 `(x + bb)^2835 − X` 求 GCD 得 `m1 mod N`。
5. 对 `m1 + i·N` 枚举（`i` 覆盖明文超出模数的倍数），按 `flag{` 等格式特征筛出完整明文。

## PoC

```python
from Crypto.Util.number import long_to_bytes
import gmpy2

N, c1, c2, c3 = 0, 0, 0, 0  # 题给

# 1) 清零 c3 低 128 位，构造 (ccc3 + x)^5 = c2^7 的小根问题
ccc3 = (c3 >> 128) << 128
cc2 = pow(c2, 7, N)
R.<x> = PolynomialRing(Zmod(N))
f = ((ccc3 + x)^5 - cc2).monic()
res = f.small_roots(X=2^128, beta=0.4, epsilon=0.02)
X = (ccc3 + int(res[0])) % N          # X = m2^2835 mod N
e1 = c3 - X                           # 恢复出 128-bit 的 e

# 2) 除掉 e 的幂次，得到 m1^2835
cc1 = (c1 * gmpy2.invert(pow(e1, 2835, N), N)) % N

# 3) 逐字节 +3 的仿射关系常量（普通字节 +3*256^i；>=125 的字节回绕，差值为 -125*256^i）
bb = 0
for i in range(130):          # 长度按明文实际字节数；回绕位置按明文已知布局确定
    bb += (3 if i != 88 else -125) * (256 ** i)

# 4) Franklin-Reiter：gcd(x^2835 - cc1, (x + bb)^2835 - X)
def attack(c1, c2, a, b, e, n):
    PR.<x> = PolynomialRing(Zmod(n))
    g1 = x^e - c1
    g2 = (a*x + b)^e - c2
    def gcd(g1, g2):
        while g2:
            g1, g2 = g2, g1 % g2
        return g1.monic()
    return -gcd(g1, g2)[0]

m1 = attack(cc1, X, 1, bb, 2835, N)
for i in range(2 ** 16):              # 明文可能大于 N
    m = int(m1) + i * N
    if b"flag" in long_to_bytes(m):
        print(long_to_bytes(m))
        break
```

## 变体与关联

- 变体：配平倍数不限于 5/7，只要存在 `a·k1 = b·k2` 即可把两条密文对齐到同一幂次。
- 变体：隐藏参数不一定是 `e`，也可以是 `p` 的高位、填充值等小量；核心都是“已知密文 + 小未知量 + 可对齐幂次 → Coppersmith”。
- 关联：[[crypto-rsa-franklin-reiter-affine-related-message]]（仿射相关消息 GCD 的基本形式）、[[crypto-rsa-lcg-exponent-leak-power-sums-franklin-reiter]]（幂泄露 + FR）、[[crypto-rsa-hidden-e-prime-counting-close-prime]]（另一种隐藏 e 的恢复方式）、[[crypto-rsa-small-exponent-plaintext-sum-groebner-basis]]。
- 边界：`e` 位宽接近或超过 Coppersmith 界时小根失败；关系常量计算错误（回绕字符）会使 GCD 得不到一次因子；明文大于 `N` 时必须枚举倍数。

## 检测与防御

- 检测（CTF 视角）：密文之间出现“同幂次差一个小量”的等式，或指数、系数存在整数倍关系可配平；优先尝试低位置零 + 小根恢复隐藏参数。
- 防御（实现视角）：不要把秘密参数以加法藏在公开值中；使用标准填充与随机化；不要复用同一模数加密相关明文。
