---
id: crypto-rsa-polynomial-ring-gf2-binary-phi-2n-minus-1
title: GF(2)[x] 二元多项式 RSA：N=p(x)q(x) 因子分解后按 φ(p)=2^deg(p)−1 求整数私钥，借 GF(2^2049) fetch_int/integer_representation 在整数与多项式间互转解密
type: scenario
domain: crypto
path: crypto/rsa
technique: polynomial-ring-rsa-gf2-binary-field-phi-2deg-minus-1
tags:
- crypto
- rsa
- polynomial-ring
- gf2
- finite-field
- irreducible-polynomial
- euler-phi
- sage
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1342
  verified_at: '2026-12-17T02:47:48+08:00'
  notes: 已对照原文代码与 6 张截图核对：R.<a>=GF(2^2049)、fetch_int/integer_representation 互转、factor(n) 两因子次数 821 与 1227、phi=(2^821-1)(2^1227-1)、inverse_mod 后 pow(c_poly,d,n) 解密均与原文一致；已修正截图中 flag 首段转录（P1ea5e）与随机填充为补足到 256 字节的表述；dedup_review 成立（与 GF(p) 系数域既有卡不同：GF(2) 位映射与整数 phi）；未在本机复跑
url: /docs/crypto/rsa/crypto-rsa-polynomial-ring-gf2-binary-phi-2n-minus-1/
draft: false
kb_aliases:
- 多项式 RSA
- 二元多项式 RSA
- GF(2) 多项式环 RSA
- GF(2^2049) 多项式 RSA
- 不可约多项式欧拉函数 2^n-1
- fetch_int integer_representation
---

## 一句话结论

当 RSA 的模数是 GF(2) 上二元多项式环里的 `N(x)=p(x)·q(x)`（p、q 为不可约多项式，deg 821 与 1227，N 的 deg 2048）、明文按位映射为多项式时，不可约多项式 p 的欧拉函数是 `φ(p)=2^{deg(p)}−1`（而不是 `p(x)−1` 或 `2^{deg}`），于是 `φ(N)=(2^{821}−1)(2^{1227}−1)` 是普通整数；对 N 因式分解取两个因子的次数后求 `d≡e⁻¹ mod φ(N)`，在 GF(2)[x]/(N) 中模幂 `pow(c_poly, d, n)` 即得明文多项式，再借 `GF(2^2049)` 的 `integer_representation()/fetch_int()` 在多项式与整数（256 字节、2048 位）之间互转还原 flag。

## 原理

- **多项式 RSA 结构**：公开 `n`（GF(2) 上二元多项式，deg 2048）、`e`；加密 `c = m^e mod n`；`n=p(x)·q(x)` 是 GF(2)[x] 中两个不可约多项式的乘积，由 CRT `GF(2)[x]/(n) ≅ GF(2)[x]/(p) × GF(2)[x]/(q)`，单位群阶为 `φ(n)=φ(p)·φ(q)`，RSA 的 `m^{ed}≡m mod n` 仍成立。
- **不可约多项式的欧拉函数**：p(x) 在 GF(2) 上不可约、deg(p)=n。GF(2)[x] 中次数小于 n 的多项式共 2^n 个（含零），非零的 2^n−1 个都与 p(x) 互素（有非常数公因式则次数 ≥ n，矛盾），所以 `φ(p)=2^n−1`。对 deg 821 与 1227 的因子即 `φ(p)=2^821−1`、`φ(q)=2^1227−1`，`φ(N)` 是整数。
- **常见坑**：把整数 RSA 的 `φ(x)=x−1` 或 `φ(n)=(p−1)(q−1)` 照搬到多项式会得到多项式形式的 phi，`inverse_mod(e, phi)` 会因 e 是整数而报错；强制把它转成整数得到的 d 也是错的，解出的明文是乱码。必须用 `φ(p)=2^deg(p)−1` 的整数结果。
- **整数 ↔ 二元多项式表示**：消息 ≤256 字节 = 2048 位，正好是 GF(2)[x]/(n) 中次数 <2048 的多项式空间。用 Sage 的 `R.<a> = GF(2^2049)`（2^2049 > 2^2048）做转换：`R.fetch_int(int)` 把整数的二进制位当作 GF(2) 多项式系数，`R(poly).integer_representation()`（或 `R(poly)` 后取整）反向把次数 <2049 的多项式还原为整数；`pow` 的模数 n 与消息/密文多项式都在 GF(2)[x]（多项式环 P）中。
- **改动流程**：分解 `n` 得到两个不可约因子及其次数（Sage `factor(n)` 很快）→ 算整数 phi → `d = inverse_mod(e, phi)` → `pow(c_poly, d, n)` → 多项式转整数 → 字节串。

## 触发条件

- 题目/crypto 服务给出 GF(2) 上的多项式模数 n（可分解为两个不可约多项式）、整数 e、以及字节/十六进制形式的密文；
- 明文按位映射到多项式（本例 256 字节以内），`e` 与 φ(N) 互素；
- 有 SageMath 之类的多项式/有限域运算环境与多项式因式分解能力；
- 可使用 `GF(2^2049)`（或等价的位展开）完成整数与多项式之间的互转。

## 利用步骤

1. 读取密文文件字节，转成整数：Python 2 `int(bytes.encode('hex'), 16)`，Python 3 `int.from_bytes(data, 'big')`。
2. `R.<a> = GF(2^2049)`；用 pubkey 中的多项式环构造 `c_poly = P(R.fetch_int(c))`（把密文整数变成 GF(2) 多项式）。
3. 对 `n` 因式分解（`factor(n)`），得到两个不可约因子 `p`（deg 821）与 `q`（deg 1227）（只需次数）。
4. 按公式计算整数 `phi_int = (2^821 − 1) * (2^1227 − 1)`，`d = inverse_mod(e, phi_int)`（e 取整数）。
5. `flag = pow(c_poly, d, n)`；`flag_int = R(P(flag)).integer_representation()`；`libnum.n2s(flag_int)`（或 `flag_int.to_bytes(256,'big')`）得到明文字节串，截取 flag。
6. 校验解密结果是否为可读明文；若乱码，检查 φ 是否错用 `(p−1)(q−1)` 或多项式形式。

## PoC

```python
# Sage（Python 2 写法，原文环境）
data = open('./flag.enc', 'rb').read()
c = int(data.encode('hex'), 16)
R.<a> = GF(2^2049)
c_poly = P(R.fetch_int(c))                 # P 为 pubkey 导出的 GF(2) 多项式环

P_fac, Q_fac = [f for f, _ in n.factor()]   # deg 821 / deg 1227 的不可约因子
assert P_fac.degree() == 821 and Q_fac.degree() == 1227
phi_int = (2^821 - 1) * (2^1227 - 1)        # 2^deg(p)-1 与 2^deg(q)-1 之积（整数）
d = inverse_mod(e, phi_int)
flag = pow(c_poly, d, n)
flag_int = R(P(flag)).integer_representation()

import libnum
print(libnum.n2s(flag_int))
```

说明：原文实际按 `phi_int=(2^1227−1)*(2^821−1)` 计算（对应 deg 1227 与 deg 821 的两个因子），解密后截图得到 `flag{P1ea5e_k33p_N_as_A_inTegeR~~~~~~}` 及补足到 256 字节的随机填充字节（原文 `ptext = flag + os.urandom(256-len(flag))`）。原文环境用 Python 2 + Sage；PoC 未在本机复跑。

## 变体与关联

- **同族主卡**：[[crypto-rsa-polynomial-ring-gf-p-phi-pn-minus-1]]（GF(p) 系数域的多项式 RSA，φ(P)=p^deg(P)−1；本卡是 p=2 的 GF(2)[x] 二元多项式特例，并给出 GF(2^2049) fetch_int/integer_representation 的整数↔多项式表示与整数 φ 的坑）。
- **变体**：因子个数 ≥3 时 φ 为各 `2^{deg_i}−1` 之积；系数域换成 GF(2^k) 时 φ(P)=(2^k)^{deg}−1；明文映射可改为别的位打包方式（需同步调整整数↔多项式互转）；e 与 φ 不互素时需改走求根/提升类方法。
- **关联**：[[crypto-rsa-e-not-coprime-phi-reduced-inverse-root]]（e 与 φ 不互素）、[[crypto-rsa-franklin-reiter-affine-related-message]]（整数 RSA 多项式 GCD 攻击）。
- **边界**：n 无法在可接受时间分解、e 与 φ(N) 不互素、或消息长度超过 2048 位（deg n）时该直接解密链不成立；实现时使用成熟库并审计 φ 计算。

## 检测与防御

- 本题型记录。现实启示：在 GF(2)[x] 或扩域等代数结构上套用 RSA，必须按该结构的单位群阶计算 φ（不可约多项式是 `|F|^{deg}−1` 而非"自身减一"），否则公钥参数错误；同时模数多项式必须足够大且难以分解、消息映射必须单射；不要把整数 RSA 的公式直接搬到多项式环。
