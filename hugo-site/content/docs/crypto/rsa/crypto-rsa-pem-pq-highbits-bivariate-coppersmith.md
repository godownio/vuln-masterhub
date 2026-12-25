---
id: crypto-rsa-pem-pq-highbits-bivariate-coppersmith
title: RSA 私钥 PEM 中 p、q 只保留高位（低位置零）：构造 (ph+x)^a(qh+y)^b ≡ 0 mod n 的二元 Coppersmith 分解
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-pem-pq-partial-highbits-bivariate-coppersmith
tags:
- crypto
- rsa
- coppersmith
- bivariate
- small-roots
- partial-key-exposure
- lattice
- pem
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1103
  verified_at: '2026-12-13T02:09:47+08:00'
  notes: 已对照原文核对并修正：原文exp中f=(ph+x)^5(qh+y)^2、phi=p^4(p-1)q(q-1)，即模数为n=p^5*q^2的多幂次形式，原卡误按n=p*q讲授任意a,b与phi=(p-1)(q-1)，已修正为幂次结构(验证p^5*q^2=n、phi=p^4(p-1)q(q-1))，staging同步；未知位界2^496/2^400与m=2,d=3参数与原文一致；PoC未在本机执行
url: /docs/crypto/rsa/crypto-rsa-pem-pq-highbits-bivariate-coppersmith/
draft: false
kb_aliases:
- p、q 高位泄露
- PEM prime1 prime2 低位置零
- 二元 Coppersmith 分解 RSA
- (ph+x)^5(qh+y)^2
- partial key exposure p q
- 私钥文件损坏只剩高位
---

## 一句话结论

当 RSA 私钥（PEM/DER）里的 `prime1`、`prime2` 被截断、只保留了 p、q 的高位（低位大量为 0），而 `n`、`e`、`c` 仍可用时，可把素数写成 `p = ph + x`、`q = qh + y`（`x、y` 为未知低位），利用模数为幂次形式 `n = p^{a0}·q^{b0}`（本题 `p^5·q^2`）时取 `a≥a0`、`b≥b0` 即 `p^a·q^b ≡ 0 (mod n)` 构造 `f(x,y) = (ph+x)^a(qh+y)^b ≡ 0 (mod n)`，用二元 Coppersmith（自实现 `small_roots`）在 `x、y` 的界内求小根，恢复完整 p、q 后按常规 RSA 解密。

## 原理

- **私钥文件的字段**：标准 RSAPrivateKey 的 ASN.1 结构依次是 version、n、e、d、prime1(p)、prime2(q)、exponent1、exponent2、coefficient。若导出/存储时把 prime1、prime2 的低位清零（截断），解析出来就是 `ph = p & ~mask`、`qh = q & ~mask`，未知部分 `x = p − ph`、`y = q − qh` 都是小整数。
- **为什么构造的多项式模 n 为 0**：`(ph+x) = p`、`(qh+y) = q`。本题模数是幂次形式 `n = p^5·q^2`（由 f 取 5 次与 2 次、φ 按 p⁴q¹ 计算可反推），因此取 `a ≥ 5`、`b ≥ 2` 时有 `p^a·q^b = p^{a−5}q^{b−2}·p^5·q^2 = p^{a−5}q^{b−2}·n ≡ 0 (mod n)`（指数 a、b 不低于 n 中各素因子的幂次即可，并非任意 a,b≥1；若 n=p·q 则 a=b=1 也成立）。因此在真实根 `(x0,y0)` 处 `f(x0,y0) ≡ 0 (mod n)`，这正是二元 Coppersmith 小根问题的输入：在 `Zmod(n)` 上找满足 `f(x,y) ≡ 0` 且 `|x|<X, |y|<Y` 的整数对。
- **指数 a、b 的作用**：`a、b` 与 `small_roots` 的移位参数 `m、d` 一同决定格的维数与可解界；提高次数/调整 `(a,b)` 可让更大的未知位数（本例 `X=2^496`、`Y=2^400`）落入可解范围。原文取 `(a,b)=(5,2)`、`m=2`、`d=3` 成功。
- **small_roots 的实现要点**：把 `f` 的幂与 `x^i y^j` 移位构造成格，系数按 `X^iY^j` 缩放后 LLL，再用消元/理想簇（Sage 的 `variety`）求整数根；Sage 自带的 `small_roots` 只支持一元，多元需自实现（原文给出了完整的 bivariate `small_roots` 代码）。
- **为什么不是普通一元 Coppersmith**：这里 p、q 的高位都不完整，且模数是多幂次形式（本题 `n = p^5·q^2`，`p ≈ q ≈ n^{1/7}`，不能按 `n = p·q` 估算素数大小）；只知道 p 的一部分时可用一元 `f(x)=ph+x` 在 `beta` 参数下求解，而同时知道 p、q 的高位时，二元形式能把两个未知量一起约束，是部分密钥暴露攻击的标准做法。
- **解密**：得到完整 `p、q` 后按 `n` 的实际幂次结构计算 φ——本题 `n = p^5·q^2`，`φ(n)=p^4(p−1)·q(q−1)`；两素数标准情形才是 `φ=(p−1)(q−1)`。再 `d=e⁻¹ mod φ`、`m=c^d mod n`。

## 触发条件

- 能拿到 RSA 私钥文件（PEM/DER）或其 ASN.1 字段，且其中 `prime1/prime2` 被截断为“高位 + 若干低位 0”；`n、e、c` 已知。
- 未知低位 `x、y` 的规模在二元 Coppersmith 可解范围内（与 `n` 的位数、`(a,b,m,d)` 参数有关）。
- 能运行 Sage/含 LLL 与多元 small_roots 的环境。
- 仅用于授权测试与密码学题目分析。

## 利用步骤

1. 解析 PEM：`openssl asn1parse -in key.pem` 或转十六进制查看 ASN.1 字段，识别 `n、e、d、prime1、prime2`；确认 prime1/prime2 尾部是大段 0（被截断）。
2. 提取 `ph、qh`（截断值）与位数，计算未知低位长度：`x < 2^k1`、`y < 2^k2`（本例 `k1=496`、`k2=400`）。
3. 在 `Zmod(n)` 上定义 `f = (ph + x)^a * (qh + y)^b`，选用合适的 `(a,b)`（本例 5、2）与 `m、d`，调用自实现的二元 `small_roots(f, (2^k1, 2^k2), m=2, d=3)`。
4. 取回根 `(x0,y0)`，得 `p = ph + x0`、`q = qh + y0`，按 n 的实际结构验证（本题 `n = p^5·q^2`，应验证 `p**5 * q**2 == n`，而不是 `p*q == n`）。
5. 按 n 的实际幂次结构计算 `φ`（本题 `p^4(p−1)·q(q−1)`）与 `d`，解密得到明文；若根不唯一，逐个按结构验证素数对。

## PoC

```python
# Sage：需要自实现多元 small_roots（原文提供完整实现，这里只保留核心调用）
n, e, c = ...            # 从 PEM 与题面提取
ph, qh = ...             # prime1 / prime2 的截断值（低位置零）
k1, k2 = 496, 400        # 未知低位位数

R.<x, y> = PolynomialRing(Zmod(n))
f = (ph + x)^5 * (qh + y)^2
roots = small_roots(f, (2^k1, 2^k2), m=2, d=3)
x0, y0 = roots[0]
p, q = ph + int(x0), qh + int(y0)
e1, e2 = 5, 2            # 本题 n = p^5 * q^2（多幂次模数）
assert p**e1 * q**e2 == n

phi = p**(e1 - 1) * (p - 1) * q**(e2 - 1) * (q - 1)
d = inverse_mod(e, phi)
print(bytes.fromhex(hex(pow(c, d, n))[2:]))
```

说明：`small_roots` 的移位参数与指数需要按未知位数调参；原文以 `(5,2)`、`m=2`、`d=3` 对 496/400 位未知量求根成功。PoC 未在本机执行。

## 变体与关联

- **一元高位攻击**：只知道 p 的高位（`ph+x`，未知比例不超过经验界）用一元 `small_roots`，超出界时爆破邻近位/调小 epsilon，见 [[crypto-rsa-high-bits-insufficient-brute-epsilon-tuning]]。
- **CRT 分片恢复高位**：p 的高位由多个小模数余数拼出后再一元 Coppersmith，见 [[crypto-rsa-crt-multi-modulus-high-bits-coppersmith-low-bits]]。
- **二元 Coppersmith 的另一种构造**：未知量来自两次模逆的低位，消元后求两个小根，见 [[crypto-rsa-bivariate-coppersmith-two-small-roots]]；本卡的多项式来自 `p^a q^b ≡ 0 mod n` 的平凡倍数关系，构造与界不同。
- **dp 高位/多素数部分密钥**：[[crypto-rsa-dp-high-bits-bivariate-coppersmith]]、[[crypto-rsa-multiprime-partial-key-coppersmith]]。
- **边界**：未知低位过长（超过格可解界）、`(a,b,m,d)` 调参不足时 `small_roots` 返回空；p、q 完全未知时二元形式退化为普通分解，无解。

## 检测与防御

- 检测/审计：私钥文件应做完整性校验（n = p·q、CRT 系数一致性）；出现 prime1/prime2 尾部大量 0、字段长度异常或“截断导出”的实现要视为严重缺陷。
- 防御：私钥只在安全环境完整存储，禁止截断/脱敏导出；密钥文件加密保存并按敏感数据管理；发现部分泄漏即作废并更换密钥。
