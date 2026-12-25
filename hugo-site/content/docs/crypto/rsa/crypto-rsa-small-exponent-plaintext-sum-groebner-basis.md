---
id: crypto-rsa-small-exponent-plaintext-sum-groebner-basis
title: RSA 小指数 e=17 明文分段且泄露明文和：Gröbner 基在 Zmod(N) 上解 x^e=c1、y^e=c2、z^e=c3、x+y+z=s 恢复全部明文
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-e17-plaintext-sum-groebner-basis
tags:
- crypto
- rsa
- small-exponent
- groebner
- multivariate
- sage
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1037
  verified_at: '2026-12-10T10:19:33+08:00'
  notes: 已对照原文全文核对，方程组构造、Sage 求基、取负模 N 与原文一致；原文 0 图；无来源泄漏；crypto 场景不适用 affected_versions
url: /docs/crypto/rsa/crypto-rsa-small-exponent-plaintext-sum-groebner-basis/
draft: false
kb_aliases:
- RSA 明文和
- 小明文 e=17
- Gröbner 基解 RSA
- Ideal.groebner_basis()
- 多变量多项式方程组 RSA
- 分段 flag RSA
---

## 一句话结论

同一 RSA 模数下把 flag 切成三段 `m1,m2,m3` 用小指数 `e=17` 加密，并额外泄露明文和 `s=m1+m2+m3` 时，可在 Sage 的 `Zmod(N)` 多项式环中构造理想 `I=⟨x^e-c1, y^e-c2, z^e-c3, x+y+z-s⟩`，调用 `Ideal.groebner_basis()` 直接被约化成三条线性多项式 `x+a1, y+a2, z+a3`，取负模 N 即得三段明文并拼回 flag——无需分解 N，也不依赖广播攻击或 Coppersmith 的界。

## 原理

- **方程组构造**：已知 `c1=m1^e mod N, c2=m2^e mod N, c3=m3^e mod N` 与 `s=m1+m2+m3`，则在环 `Zmod(N)[x,y,z]` 中，解 `(m1,m2,m3)` 一定是理想 `I = (x^e-c1, y^e-c2, z^e-c3, x+y+z-s)` 的零点。
- **Gröbner 基的作用**：Gröbner 基是多变量多项式的"高斯消元"——对理想做约化，得到与原方程组同解但形状规范的一组生成元；Sage 的 `Ideal.groebner_basis()` 默认按 degrevlex 等序计算，本例约化后直接得到 `x+a1, y+a2, z+a3` 形式的线性基（每个变量被唯一确定），于是 `m1=(-a1) mod N` 等。
- **为什么能线性化**：`x+y+z=s` 给出了变量间的线性约束，`x^e-c1` 在模 N 下把每个变量限制在有限根集（e 与 φ(N) 的关系决定根数）；三者联立后解集退化为有限个（本题唯一）点，Gröbner 基的消元过程把高次项逐一消去，最终每个变量单独以一次多项式出现。取每个基多项式的常数项即得 `a_i`。
- **为什么不需要分解 N**：计算在商环 `Zmod(N)` 中进行，只要约化过程不遇到零因子即可正常完成；本题的 N 为两个大素数之积，Sage 的约化在绝大多数步骤里表现得像域，实测直接得出线性基。
- **适用面**：任何"小 e + 同一模数 + 明文间存在已知线性（或低次）关系"的场景都可套用；若只有仿射关系（如 `m2=a·m1+b`）则对应 Franklin-Reiter，若有多组不同模数则对应 Håstad 广播。

## 触发条件

- 同一 `N` 下用较小指数 `e`（本例 17）分别加密同一秘密的多段（如分段 flag），密文与指数已知；
- 额外泄露/可推出明文间的线性关系（本例为和 `s`；其他如差、加权和、已知部分明文均可扩展）；
- 各段明文小于 N 且 `m^e mod N` 未发生回绕歧义（否则先按 `c+kN` 枚举）；
- 计算环境可运行 Sage（`PolynomialRing(Zmod(N))` 与 `Ideal.groebner_basis()`）。

## 利用步骤

1. 收集 `N, e, c1, c2, c3, s`。
2. 在 Sage 中建立 `R.<x,y,z> = PolynomialRing(Zmod(N))`，构造四个多项式 `x^e-c1, y^e-c2, z^e-c3, s-x-y-z`。
3. `I = Ideal([...]); B = I.groebner_basis()`，观察基是否为 `x+a1, y+a2, z+a3` 的线性形式。
4. 取 `m_i = (-a_i) mod N`，`long_to_bytes` 后按顺序拼接得到 flag。
5. 若基不是线性（关系不足或 e 过大），补充泄露的明文关系或改用 Coppersmith/结式消元。

## PoC

```python
from Crypto.Util.number import *
p, q = getPrime(256), getPrime(256)
N = p * q
m1 = bytes_to_long(b"flag{12345678901234567890")
m2 = bytes_to_long(b"1234567890123456789012345")
m3 = bytes_to_long(b"6789012345678901234567890}")
e = 17
c1, c2, c3 = pow(m1,e,N), pow(m2,e,N), pow(m3,e,N)
s = m1 + m2 + m3

# Sage
R.<x,y,z> = PolynomialRing(Zmod(N))
I = Ideal([x^e - c1, y^e - c2, z^e - c3, s - x - y - z])
B = I.groebner_basis()
# 输出形如 x + a1, y + a2, z + a3
m1_, m2_, m3_ = [(-b.constant_coefficient()) % N for b in B]
print(long_to_bytes(int(m1_)) + long_to_bytes(int(m2_)) + long_to_bytes(int(m3_)))
```

原文实测输出 `flag{1234567890123456789012345678901234567890123456789012345678901234567890}`。

## 变体与关联

- 变体：明文关系换成 `Σ a_i·m_i = s`、已知部分明文段、或两两乘积关系，均可加入理想一起约化；e 与 φ(N) 不互素时根数变多，可能得到多条候选。
- 关联：`crypto-rsa-franklin-reiter-affine-related-message`（两明文仿射关系的高次 GCD 解法）、`crypto-rsa-affine-broadcast-crt-coppersmith`（多模数广播）、`crypto-rsa-prime-bit-chunks-multivariate-coppersmith-tiered`（多元 Coppersmith）；本卡是"线性关系 + 小指数"下的 Gröbner 直接消元。
- 边界：需要至少一条连接各变量的已知关系；若 `m_i^e` 回绕（m^e ≥ N）需枚举 `c+kN` 的 e 次根；Gröbner 计算复杂度随变量数/次数增长，变量多时需换消元/结式。

## 检测与防御

- 密码协议侧：禁止用同一 RSA 模数、小指数加密具有已知线性关系的多段消息；使用 OAEP 等随机化填充；避免泄露明文的和/差/加权和等代数关系。
- 参数侧：e 取 65537、模数足够大且每段接近模数长度（减少回绕枚举）；不同用途密钥分离。
- 检测：CTF/审计场景中出现同 N 小 e 多密文 + 明文线性关系泄露的组合；Sage 流量/脚本中出现 `groebner_basis`、`Zmod(N)`、`x^e` 等特征。
