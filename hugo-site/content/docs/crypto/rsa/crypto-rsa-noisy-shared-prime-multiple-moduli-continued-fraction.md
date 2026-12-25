---
id: crypto-rsa-noisy-shared-prime-multiple-moduli-continued-fraction
title: 共享大素数 q 的带噪双模数 n_i=p_i·q+r_i：连分数 n0/n1 还原 p_i，再由 gift 模关系解 b、r0 恢复 q 并解密
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-noisy-shared-prime-moduli-continued-fraction-recover
tags:
- crypto
- rsa
- continued-fraction
- shared-prime
- noisy-modulus
- lattice
- hnp
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1149
  verified_at: '2026-12-13T11:20:41+08:00'
  notes: 已对照原文全文与24张图片核对；连分数还原p0/p1、模p0解b、由gift关系求r0并恢复q解密的推导与原文图17/19/21一致，HNP格解b与原文图19变体一致；未本地重跑
url: /docs/crypto/rsa/crypto-rsa-noisy-shared-prime-multiple-moduli-continued-fraction/
draft: false
kb_aliases:
- n_i = p_i*q + r_i
- 带噪共享素数模数
- 比值连分数恢复小素数
- gift 模关系解 b
- p0*n1-p1*n0 消去 q
- 共享大素数的两个模数
---

## 一句话结论

当两个约 2560 位的模数形如 `n_i = p_i·q + r_i`（`q` 是 2048 位大素数、共享；`p_i` 是 512 位小素数；`r_i < 2^1024` 是中等噪声）时，`n0/n1 ≈ p0/p1` 的误差约 `r/(q·p)`，远小于 `1/(2p1²)`，对 `n0/n1` 做连分数即可从收敛子还原 `p0,p1`；随后利用泄露的模关系 `gift ≡ (p0·a − p1)·b⁻¹ (mod p0·p1²)`，模 `p0` 化简得 `gift ≡ −p1·b⁻¹`，直接解出 512 位的 `b`；再由 `r1 = a·r0 mod p1²` 与 `p0·n1 − p1·n0 = r0·(a·p0 − p1)` 求 `r0`，`q = (n0 − r0)/p0`，最后按模素数 `q` 的 RSA（`φ=q−1`）解密。

## 原理

- **为什么连分数能还原 p_i**：`n_i/q = p_i + r_i/q`，故
  `n0/n1 = (p0 + r0/q)/(p1 + r1/q) ≈ p0/p1`，
  误差量级约 `r_i/(q·p1)`（1024−2048−512 =  −1536 位），远小于 Legendre 定理要求的 `1/(2p1²)`（≈ −1025 位），所以 `p0/p1` 必是 `n0/n1` 的某个连分数收敛子；筛"分子分母都是 512 位素数"即得 `p0,p1`。
- **为什么 gift 关系能解 b**：`gift ≡ (p0·a − p1)·b⁻¹ (mod p0·p1²)`。两边模 `p0`，`p0·a` 项消失：
  `gift ≡ −p1·b⁻¹ (mod p0)` → `b⁻¹ ≡ −gift·p1⁻¹ (mod p0)` → `b ≡ (−gift·p1⁻¹)⁻¹ (mod p0)`。
  因 `b < 2^512 < p0`，模 p0 的解就是 b 本身，无需格。
- **另一种解 b（HNP 格）**：把 `gift·b = p0·a − p1 + k·p0·p1²` 看作"未知 a、b 与误差"的线性关系，构造
  `[[1, 0, p0·gift⁻¹], [0, 2^512, p1·gift⁻¹], [0, 0, p0·p1²]]`，
  系数 `(a, −1, k)` 左乘得到 `(a, 2^512, b)`（各分量同量级），LLL 后短向量末位即 b。
- **为什么能恢复 r0 与 q**：`r1 = a·r0 mod p1²`，乘 p0 得 `r1·p0 ≡ a·r0·p0 (mod p0·p1²)`；又 `p1·n0 = p1·p0·q + p1·r0`、`p0·n1 = p0·p1·q + p0·r1`，两式相减消去 `p0·p1·q`：
  `p0·n1 − p1·n0 = p0·r1 − p1·r0 ≡ r0·(a·p0 − p1) (mod p0·p1²)`，
  故 `r0 = (a·p0 − p1)⁻¹·(p0·n1 − p1·n0) ≡ gift⁻¹·b⁻¹·(p0·n1 − p1·n0) (mod p0·p1²)`。得到 r0 后 `q = (n0 − r0)/p0`，可直接整除验证。
- **解密**：题目的密文是 `c = m^e mod q`（模数就是大素数 q），故 `φ = q − 1`，`d = e⁻¹ mod (q−1)`，`m = c^d mod q`。
- **参数边界**：噪声 `r_i` 必须显著小于 `q·p_i`（否则比值不再逼近 p0/p1）；p_i 需足够小（使 `1/(2p1²)` 大于误差）；连分数候选要按位宽/素性筛选；gift 关系中的 b 需小于 p0 才能用模 p0 直接还原。
- **说明**：原文同时给出"HNP 格解 b"和"模 p0 解 b"两种路线，思路一致；本卡以模 p0 路线为主、格路线为变体。

## 触发条件

- 两个模数 `n0,n1` 结构已知或可推断为 `p_i·q + r_i`：共享一个远大于 `p_i` 的素因子 q，且各自带有中等大小噪声 r_i。
- `p_i` 位宽明显小于 q 且噪声 `r_i` 满足 `r/(q·p) < 1/(2p²)`，使连分数收敛子命中 `p0/p1`。
- 题目额外给出含 `p0,p1,a,b` 的模关系（如 `gift=(p0·a−p1)·b⁻¹ mod p0·p1²`）以及 `r1` 与 `r0` 的递推（如 `r1=a·r0 mod p1²`）。
- 密文模数为 q（或可转为模 q 的 RSA）；e 与 q−1 互素。

## 利用步骤

1. 对 `n0/n1` 做连分数展开，遍历收敛子 `(p1,p0)`（顺序按实现），筛分子/分母均为 512 位且素数的候选，得到 `p0,p1`。
2. 解 b（模 p0 路线）：`t = gift % p0`，`ib = ((p0 − t) * inverse_mod(p1, p0)) % p0`，`b = inverse_mod(ib, p0)`；验证 `b.bit_length()` 约 512。
3. 解 r0：`mod = p0*p1*p1`，`r0 = inverse_mod(gift, mod) * inverse_mod(b, mod) * (p0*n1 − p1*n0) % mod`。
4. 恢复 q：`q = (n0 − r0) // p0`，断言 `q*p0 + r0 == n0` 且 q 为素数。
5. 解密：`d = inverse_mod(e, q−1)`，`m = pow(c, d, q)`，`long_to_bytes(m)` 验证 flag 格式。
6. 若第 1 步未命中，检查噪声/位宽假设，或改用同时逼近的 LLL 构造；若 b 还原失败，改走 HNP 格路线解 b。

## PoC

```python
from Crypto.Util.number import isPrime, inverse, long_to_bytes

n = [...]      # 两个模数 n0, n1
gift = ...
e = 65537
c = ...

# 1) 连分数求 p0,p1
def continued_fraction(x, y):
    cf = []
    while y:
        cf.append(x // y)
        x, y = y, x % y
    return cf

def convergents(cf):
    num, den = 0, 1
    out = []
    for a in cf:
        num, den = den, a * den + num
        out.append((num, den))
    return out

p = None
for pp1, pp0 in convergents(continued_fraction(n[0], n[1])):
    if pp1.bit_length() == 512 and pp0.bit_length() == 512 and isPrime(pp1) and isPrime(pp0):
        p = [pp0, pp1]
        break
p0, p1 = p

# 2) 模 p0 解 b
t = gift % p0
ib = ((p0 - t) * inverse(p1, p0)) % p0
b = inverse(ib, p0)

# 3) 解 r0 与 q
mod = p0 * p1 * p1
r0 = inverse(gift, mod) * inverse(b, mod) * (p0 * n[1] - p1 * n[0]) % mod
q = (n[0] - r0) // p0
assert q * p0 + r0 == n[0] and isPrime(q)

# 4) 解密（密文模数为素数 q）
d = inverse(e, q - 1)
print(long_to_bytes(pow(c, d, q)))
```

说明：原文用该链完整解出 flag；PoC 未在本会话重跑，位宽（512/1024/2048）与变量名按题目实际填写。HNP 格解 b 的替代构造见"变体与关联"。

## 变体与关联

- **解 b 的 HNP 格路线**：`M = [[1, 0, p0·gift⁻¹], [0, 2^512, p1·gift⁻¹], [0, 0, p0·p1²]]`，LLL 后短向量末位为 b（要求 a、2^512、b 位宽相近）。
- **同结构多模数**：`n_i = p_i·q + r_i` 多于两组时，可两两连分数/联立同时逼近恢复各 p_i；噪声更小时甚至 `gcd(n_i − r_i)` 直接出 q。
- **对照 AGCD**：AGCD 是 `x_i = p·q_i + e_i`（小噪声相对 p 很小），用 SDA 格恢复 p，见 [[ctf-crypto-agcd-sda-lattice-small-error-recovery]]；本卡的噪声相对 p 很大、相对 q·p 很小，靠的是比值逼近而不是近似公因子。
- **连分数/RSA 家族**：结构相似双模数的连分数恢复见 [[crypto-rsa-structurally-related-moduli-continued-fraction-crt]]；高精度有理泄漏的连分数见 [[ctf-crypto-ntru-hint-continued-fraction-lll-factor-rsa]]、[[crypto-rsa-continued-fraction-lambda-factorization]]。
- **HNP 格基础**：本卡 gift 的格解法与 [[ctf-crypto-hnp-small-additive-error-lll-key-recovery]] 同构（对角模数 + 两行系数 + 缩放）。
- **边界**：r_i 过大、p_i 不够小、q 不素或 gift 关系结构不同，都会使连分数/模 p0 化简失效；拿到 q 后若 q 非素数则 φ 需按实际结构计算。

## 检测与防御

- **密钥生成**：不同模数不得复用素数因子；素数必须独立随机生成，禁止 `n = p·q + r` 这类带结构化噪声的构造用于真实 RSA。
- **审计**：出现同一服务/题库的多张模数时，先做两两 `gcd` 与 `n_i/n_j` 连分数检查；比值逼近小有理数、共享大因子或带可预测噪声都是危险信号。
- **防御**：真实系统使用标准库生成 RSA 模数；不要把含私钥参数的有理式/模关系作为提示公开；`r`、`a`、`b` 等辅助量与素数 q 的关系不应可被模小素数消元。
- **检测**：模数位宽异常（如 2560 位）、噪声项、共享因子筛查；发现后立即轮换密钥并审计历史密文。
