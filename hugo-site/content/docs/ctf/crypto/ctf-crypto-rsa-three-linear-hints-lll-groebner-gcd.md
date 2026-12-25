---
id: ctf-crypto-rsa-three-linear-hints-lll-groebner-gcd
title: 三组 x_i=a_i·p+b_i·q 小系数 hint：LLL 求二阶关系 + Groebner 还原 a_i/b_i，再用 a2·x1−a1·x2 与 n 取 gcd 分解
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-three-linear-hints-lll-groebner-gcd
tags:
- ctf
- crypto
- rsa
- lll
- lattice
- groebner
- hint-leak
- factorization
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1153
  verified_at: '2026-12-13T12:06:38+08:00'
  notes: 已对照原文与全部6张公式图核对：三条 x_i=a_i p+b_i q（312 位未知系数）经 n 放大格首轮 LLL 得叉积二阶关系、Groebner 基取 a 的线性关系、二轮 LLL 枚举还原 a/b、gcd(a2*x1-a1*x2,n) 分解的整链与 WP 代码一致；图03 叉积向量与卡内描述吻合。与既有 100 组 180 位系数两轮 LLL 卡触发条件/格构造不同，--force 成立；未填 affected_versions 符合预期。
url: /docs/ctf/crypto/ctf-crypto-rsa-three-linear-hints-lll-groebner-gcd/
draft: false
kb_aliases:
- 三条 a_i p + b_i q 提示
- LLL Groebner 分解 RSA
- 312 位未知系数线性 hint
- 二阶关系式 gcd 分解
- orthogonal lattice RSA hint
---

## 一句话结论

当 RSA 只泄露三条 `x_i = a_i·p + b_i·q`（`a_i、b_i` 未知、约 312 位，n 约 2048 位）时，可先用 3 维格 LLL 找出使 `Σ t_i·x_i = 0` 的短系数向量（即 a、b 向量叉积对应的二阶关系），据此建立多项式理想并用 Groebner 基求出 a 各分量间的一条整数线性关系，再对这条关系做第二轮 LLL 还原出 `(a1,a2,a3)` 与 `(b1,b2,b3)`；最后 `gcd(a2·x1 − a1·x2, n)` 得到 q（或 p），从而分解 n 并解密。

## 原理

- **线性组合结构**：`x_i = a_i p + b_i q`，任意整数系数组合 `Σ t_i x_i = (Σ t_i a_i)p + (Σ t_i b_i)q`。若 `t` 同时正交于 a=(a1,a2,a3) 与 b=(b1,b2,b3)，则 `Σ t_i x_i = 0`（精确相等，不含未知因子）。
- **叉积就是最短关系**：`t = a × b = (a2b3−a3b2, a3b1−a1b3, a1b2−a2b1)` 与 a、b 都正交，分量是 312 位数的乘积（约 624 位），相对 2048 位量级很短。
- **第一轮 LLL 求关系**：构造格基行 `(n·x1, 1, 0, 0)`、`(n·x2, 0, 1, 0)`、`(n·x3, 0, 0, 1)`。组合系数 t 得到向量 `(n·(Σ t_i x_i), t1, t2, t3)`；当 `Σ t_i x_i = 0` 时首坐标为 0，向量只剩短系数块，LLL 会把它约减出来。原文 `L = matrix(hints).T.augment(matrix.identity(3)); L[:,0] *= n; L = L.LLL()`，取 `L[0]` 的 `(t,u,v)` 作为三条二阶关系。
- **Groebner 求 a 的线性关系**：把 `a3b2−a2b3 = ±t`、`a3b1−a1b3 = ∓u`、`a2b1−a1b2 = ±v`（符号组合枚举）作为 6 元多项式理想的生成元，用 `I.groebner_basis()` 求基；基中出现形如 `k1·a1 + k2·a2 + k3·a3 = 0` 的线性关系（同理对 b 也成立）。
- **第二轮 LLL 还原 a、b**：对线性关系系数 `(k1,k2,k3)` 再构 `(n·k1,1,0,0),(n·k2,0,1,0),(n·k3,0,0,1)` 的格并 LLL；短向量给出满足线性关系的小整数向量，用 `{-2..2}` 内的小系数两两组合生成候选 `xs`，把其中任意两组分别当作 `(a1,a2,a3)` 与 `(b1,b2,b3)` 去尝试（原文遍历 `combinations(xs,2)`）。
- **gcd 收尾**：`a2·x1 − a1·x2 = a2(a1p+b1q) − a1(a2p+b2q) = (a2b1 − a1b2)·q`，是 q 的倍数；`gcd(..., n)` 在差不是 p 的倍数时直接给出 q，`p = n//q` 后按常规 RSA 解密。
- **参数边界**：未知系数 312 位、n 2048 位、只有 3 条 hint 时，首轮格的短向量约 624 位，而格首列由 n·x_i 撑到 ~4096 位，差距足够 LLL 命中；若系数更大或 hint 更少，需换用更多 hint/更复杂格。

## 触发条件

- RSA 给出 3 组（或少量）`x_i = a_i·p + b_i·q`，`a_i、b_i` 未知且相对 n 较小（原文 312 位，n 2048 位）。
- 有 `n`、`e`、`c`，且能运行 SageMath（`matrix.LLL`、`PolynomialRing`、`ideal`、`groebner_basis`）。
- hint 是精确线性组合（无噪声）；有噪声时需改用 CVP/BDD 等近似格方法。
- gcd 组合需枚举 a、b 的角色与符号，原文用 `combinations(xs,2)` 与小范围系数枚举覆盖。

## 利用步骤

1. 构造 4 列格：前三行 `(n·x_i, e_i)`，其中 `e_i` 是 3 维单位向量；`L = matrix(hints).T.augment(identity(3)); L[:,0] *= n`。
2. `L.LLL()`，取最短向量 `L[0]` 的后三维 `(t,u,v)` 作为二阶关系值。
3. 在 `QQ["a1,a2,a3,b1,b2,b3"]` 中建立理想：`a3b2−a2b3 ± t`、`a3b1−a1b3 ± u`、`a2b1−a1b2 ± v`，对 8 种符号组合求 Groebner 基，筛出维数正常的解。
4. 取基中形如 `k1a1+k2a2+k3a3` 的线性多项式，构造 `(n·k_i, e_i)` 格并第二次 LLL；用短向量的小整数组合（系数 −2..2）生成候选三元组。
5. 任取两个候选分别当作 a、b 向量，计算 `g = gcd(a2*x1 − a1*x2, n)`；若 `1<g<n` 则 `q=g, p=n//g`。
6. `d = inverse(e,(p-1)(q-1))`，`m = pow(c,d,n)`，`long_to_bytes(m)` 得明文。

## PoC

```python
# Sage，按原文脚本精简
n, h1, h2, h3 = ...
hints = (h1, h2, h3)
L = matrix(hints).T.augment(matrix.identity(3))
L[:, 0] *= n
L = L.LLL()
_, t, u, v = L[0]

a1s, a2s, a3s, b1s, b2s, b3s = QQ["a1,a2,a3,b1,b2,b3"].gens()
for sign in product((-1, 1), repeat=3):
    I = ideal([
        a3s*b2s - a2s*b3s + sign[0]*t,
        a3s*b1s - a1s*b3s + sign[1]*u,
        a2s*b1s - a1s*b2s + sign[2]*v,
    ])
    if I.dimension() != -1:
        f = I.groebner_basis()[1]          # 形如 k1*a1+k2*a2+k3*a3 的线性关系
        L2 = matrix(f.coefficients()).T.augment(matrix.identity(3))
        L2[:, 0] *= n
        L2 = L2.LLL()
        xs = []
        for c1, c2 in product((-2,-1,0,1,2), repeat=2):
            _, x1, x2, x3 = c1*L2[0] + c2*L2[1]
            if all(0 <= x <= 2**312 for x in (x1, x2, x3)):
                xs.append((x1, x2, x3))
        for g1, g2 in combinations(xs, 2):
            a1, a2, a3 = g1; b1, b2, b3 = g2
            q = gcd(a2*h1 - a1*h2, n)
            if 1 < q < n:
                p = n // q
                d = inverse_mod(0x10001, (p-1)*(q-1))
                print(long_to_bytes(pow(c, d, n)))
                exit()
```

## 变体与关联

- hint 数量更多、系数更短时可放宽：100 组 180 位系数的两轮 LLL + 关系系数 gcd 方法见 [[ctf-crypto-rsa-unknown-coefficient-linear-hints-lattice-gcd]]；本条是 3 条 312 位系数、需要 Groebner 补一步二次关系还原的变体。
- 若 hint 是 `c1=a·p+q`、`c2=p+b·q` 这类大系数但结构已知的线性组合，可直接展开乘积为零并用低比特枚举 + LLL，见 [[crypto-rsa-linear-combination-leak-product-zero-lll]]。
- 若系数 a_i、b_i 已知，则直接 `gcd(a2·x1 − a1·x2, n)` 即可分解，无需格；未知时格的作用是把“叉积关系”找回来。
- 若 hint 带小噪声，精确 `Σt_i x_i=0` 不成立，需改用近似公共因子/CVP 方法（本条不覆盖）。

## 检测与防御

- 不要输出任何 `p、q` 的线性组合（即使系数保密）：多条组合足以用格方法恢复系数并分解 n。
- RSA 实现/接口只应暴露公开模数与密文；对 CTF 之外的系统，出现 `a_i p + b_i q` 形式的“提示/校验值”应按私钥泄露处理。
- 检测：返回值可表示为两个未知小系数向量的内积、且数量 ≥3 时，用 LLL 尝试找短关系即可验证泄露。
