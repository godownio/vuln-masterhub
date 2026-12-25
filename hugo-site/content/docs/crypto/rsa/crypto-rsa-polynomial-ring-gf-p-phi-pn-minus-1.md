---
id: crypto-rsa-polynomial-ring-gf-p-phi-pn-minus-1
title: 有限域多项式 RSA：N(x)=P(x)Q(x) 分解后按 φ(P)=p^deg−1 求私钥并在商环解密，系数还原明文
type: scenario
domain: crypto
path: crypto/rsa
technique: polynomial-ring-rsa-finite-field-phi-degree-decrypt
tags:
- crypto
- rsa
- polynomial-ring
- finite-field
- irreducible-polynomial
- euler-phi
- sage
- ctf
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1074
  verified_at: '2026-12-11T20:03:37+08:00'
  notes: 已对照原文核对（无图）：不可约多项式 phi(P)=p^deg-1 推导（次数小于 n 的非零多项式共 p^n-1 个且均与 P 互素）、phi(N)=phi(P)phi(Q)、N.factor() 取因子次数、d=e^-1 mod phi、商环/模 N 平方-乘解密、系数按字节逆序还原，与 Swedish RSA 题解一致；PoC 为原文 exp 的整理版。未验证点：未实际运行 Sage 求解；原文 p=43753 与题面随机 16 位素数一致，因子次序按 factor 输出。
url: /docs/crypto/rsa/crypto-rsa-polynomial-ring-gf-p-phi-pn-minus-1/
draft: false
kb_aliases:
- 多项式 RSA
- Polynomial RSA
- Swedish RSA
- GF(p)[x] 上的 RSA
- 不可约多项式欧拉函数
- 多项式环 RSA 解密
---

## 一句话结论

当 RSA 的模数不是整数而是有限域 GF(p) 上多项式环里的 `N(x)=P(x)·Q(x)`（P、Q 为不可约多项式），且明文被编码为系数为字节值的多项式时，不可约多项式 P 的欧拉函数是 `φ(P)=p^{deg(P)}−1`，于是 `φ(N)=(p^{deg P}−1)(p^{deg Q}−1)`；对 N(x) 做多项式因式分解、求出 d≡e⁻¹ mod φ(N)，在商环 GF(p)[x]/(N) 中做模幂即可解出明文多项式，其系数按字节还原即 flag。

## 原理

- 不可约多项式是不可约分解意义上的“素数”。设 P(x) 在 GF(p) 上不可约、deg(P)=n。任何次数 < n 的非零多项式 f(x) 都与 P(x) 互素：若二者有非常数公因式 d(x)，由 P 不可约知 d 只能是 P 的常数倍或 P 本身，其次数 ≥ n，与 deg(f) < n 矛盾。因此 GF(p)[x] 中次数 < n 的多项式共有 p^n 个（含零），非零的 p^n−1 个全部与 P 互素，即 `φ(P)=p^n−1`，而不是整数情形直觉上的“P−1”。
- P、Q 互素（不同不可约多项式），欧拉函数可乘：`φ(N)=φ(P)·φ(Q)=(p^{deg P}−1)(p^{deg Q}−1)`。由中国剩余定理 `GF(p)[x]/(N) ≅ GF(p)[x]/(P) × GF(p)[x]/(Q)`，单位群阶为 φ(N)，RSA 的 `m^{ed}=m`（e·d≡1 mod φ(N)）在商环中同样成立。
- 因此攻击者只需要：已知 p、N(x)、e 与密文多项式 c(x)，对 N(x) 做因式分解得到两个不可约因子及其次数（Sage 的 `N.factor()`），就能算出 φ(N) 并求私钥 d，随后用平方-乘做多项式模幂得到 `m=c^d mod N`。
- 明文构造：把 flag 字节列表当作多项式系数（`S(flag)`），故各系数都 < p；解密结果多项式的系数即 ASCII 字节，按题目构造顺序（注意系数下标与 flag 顺序可能相反）还原。
- 成立前提：N(x) 能在可接受时间内分解（本题 flag 长度 ≤ 数十字节、p 为 16 位素数，分解两个随机不可约多项式很快）；e 与 φ(N) 互素，否则需按“e | φ(N)”类问题另行处理。

## 触发条件

- 题目给出有限域素数 p、多项式模数 N(x)（可分解为两个不可约多项式）、e、密文 c(x)，明文为字节序列编码的多项式；
- 系数域 p 大于明文字节值（如 p=43753、flag 为 ASCII）；
- 计算环境具备多项式因式分解能力（SageMath 等）。

## 利用步骤

1. 在 GF(p) 上建立多项式环，把 N、c 转为多项式。
2. 对 N 因式分解得到 P、Q（不可约因子），记录 `deg(P)`、`deg(Q)`。
3. 计算 `φ = (p^deg(P) − 1) · (p^deg(Q) − 1)`，`d = inverse_mod(e, φ)`。
4. 在商环（或直接在 R 中模 N）做快速幂 `m = c^d mod N`。
5. 取 m 的系数（稀疏转稠密），按字节还原并修正顺序，得到 flag。

## PoC（Sage，关键步骤）

```python
p = 43753
e = 65537
R.<y> = PolynomialRing(GF(p))
N = R("<多项式 N(x)>")
c = R("<多项式 c(x)>")

P, Q = [f for f, _ in N.factor()]          # 不可约因子
phi = (p^P.degree() - 1) * (p^Q.degree() - 1)
d = inverse_mod(e, phi)

m, base = R(1), c                           # 平方-乘模 N
while d:
    if d & 1:
        m = (m * base) % N
    base = (base * base) % N
    d >>= 1

coeffs = m.coefficients(sparse=False)       # 系数即字节值
print(bytes(int(x) for x in coeffs[::-1]))  # 顺序按题目构造方向调整
```

## 变体与关联

- 多因子变体：N(x) 分解为三个及以上不可约多项式时 φ(N) 为各 `p^{deg}−1` 之积，同样可解。
- 系数域变体：GF(2^n)、GF(p^k) 上的多项式环 RSA，因式分解与模幂需用对应域的算法；明文系数需按位打包。
- e 与 φ(N) 不互素时退化为“已知 e | φ”类问题，需结合求根/提升思路（参见整数 RSA 的 φ 因子泄露类攻击，如 [[crypto-rsa-phi-divisor-factoring-multiprime-power]]）。
- 与整数 RSA 的对照：把 `(p−1)(q−1)` 机械照搬到多项式环会算错私钥；必须用不可约多项式的 φ 公式。整数 RSA 常规攻击可参考 [[crypto-rsa-shared-prime-batch-gcd]]、[[crypto-rsa-hastad-broadcast-e3-crt]]。

## 检测与防御

- CTF 题型记录。现实启示：在自定义代数结构（多项式环、矩阵环、扩域）上实现 RSA，安全性依赖该结构的因式分解/离散对数难度与 φ 的正确计算；模数结构可分解或参数过小时会直接崩溃。实现时应使用成熟库、限定参数规模并审计 φ 的计算方式；不要把整数 RSA 的公式直接套用到其他环。
