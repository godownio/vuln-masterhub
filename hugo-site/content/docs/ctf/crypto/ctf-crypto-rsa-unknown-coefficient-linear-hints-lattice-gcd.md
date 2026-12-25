---
id: ctf-crypto-rsa-unknown-coefficient-linear-hints-lattice-gcd
title: 多组未知系数的 a_i·p + b_i·q 提示：把 hints 放大后拼单位阵做两轮 LLL 找整数关系，再用关系系数构造 a1·c2−a2·c1 与 n 取 gcd 分解
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-unknown-coefficient-linear-hints-lattice-relation-gcd
tags:
- rsa
- hint-leak
- lll
- lattice
- gcd
- factorization
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1132
  verified_at: '2026-12-13T08:01:30+08:00'
  notes: 已对照原文与图04/05核对100组180位系数hint、两轮LLL与find!输出；未复跑LLL（confidence medium）
url: /docs/ctf/crypto/ctf-crypto-rsa-unknown-coefficient-linear-hints-lattice-gcd/
draft: false
kb_aliases:
- apbq 线性组合 hint
- 多组 ai*p+bi*q
- LLL 找 hint 整数关系
- 关系系数 gcd 分解
- 未知系数线性提示
---

## 一句话结论

当题目给出上百组 `c_i = a_i·p + b_i·q`（`a_i、b_i` 是未知的随机小系数，如 180 位）时，可把若干条 hint 用大常数 `k = 2^800` 放大后与单位阵拼成格，先 LLL 得到 hint 间的短整数关系，再对关系系数做第二轮 LLL 取"首块为零"的组合；用关系里的前两个系数构造 `a1·c2 − a2·c1 = (a1·b2 − a2·b1)·q`，与 `n` 取 `gcd` 即得到 `q`（或 `p`），从而分解 `n` 解密。

## 原理

- **未知系数的线性组合**：`c_i = a_i p + b_i q` 中任何整数组合 `Σ t_i·c_i = (Σ t_i a_i)·p + (Σ t_i b_i)·q`。如果找到一组小整数系数 `t_i` 使两个线性式落在某个素因子的倍数上（例如 `Σ t_i a_i ≡ 0`、`Σ t_i b_i` 是小非零数），组合值就只含 `q` 的倍数，与 `n` 取 `gcd` 即可分离因子。
- **为什么用 LLL**：`a_i、b_i` 是 180 位随机数，直接枚举组合不可行；但相对放大常数 `k = 2^800`，系数向量是"短"的。把 `k·c_i` 作第一列、拼接单位矩阵得到格，LLL 约减后出现的短向量对应系数 `t`，其 `Σ t_i c_i` 很小——即 hint 之间的近似整数关系。
- **两轮约减**：第一轮得到关系矩阵 `B` 后，去掉首块（hint 乘积部分）再拼一次单位阵、第二次 LLL，只保留首块系数全为 0 的短向量——即"关系之间的关系"，它们把 `p`、`q` 的系数压得更小、更接近所需形态。
- **为什么 gcd 能命中**：取关系组合 `T = s·B[0] + t·B[1]`（`s,t ∈ {0..3}`），拿前三个系数 `a1,a2,a3` 计算 `gcd(a1·c2 − a2·c1, n)`。若关系使 `a1·b2 − a2·b1` 非零且不整除 `n` 的另一因子，则 `a1·c2 − a2·c1 = (a1 b2 − a2 b1) q` 是 `q` 的倍数，`gcd` 直接给出 `q`；枚举小范围的 `s,t` 总能命中一组可行关系。
- **参数规模**：原文给 100 组 hint、`a_i,b_i` 为 180 位、`n` 为 1024 位；脚本只用前 10 组 hint 进入第一轮格，第二轮的系数范围 0..3 枚举。hint 越多、系数越短，LLL 越容易找到可用关系。
- **与前序阶段的关系**：同一题前两阶段分别是 `p+q` 提示（二次方程）与本题的多组线性 hint；后续阶段若换成 `c1 = a·p + q`、`c2 = p + b·q` 的双 hint 形态，可用已有卡 [[crypto-rsa-linear-combination-leak-product-zero-lll]] 的低位枚举 + LLL 方法。
- **边界**：hint 数量不足、系数过长或 `k` 选得不匹配时 LLL 找不到关系；本卡按原文脚本与成功输出（find! 并解出 flag 片段）整理，confidence medium，复现需按实际 hint 规模调维度与 `k`。

## 触发条件

- RSA 泄露多组 `c_i = a_i·p + b_i·q`，`a_i、b_i` 未知且相对小（原文 180 位），hint 数量足够（原文 100 组，脚本用 10 组起格）。
- 有对应的 `(n, e)` 与密文。
- 可用 SageMath/带 LLL 的数学环境；格维度与放大常数可按 hint 规模调整。

## 利用步骤

1. 解析 hints 列表，取前 `m` 条（原文 10 条）构造 `V = hints[:10]`，令 `k = 2^800`。
2. 第一轮格：`M = Matrix.column([k*v for v in V]).augment(Matrix.identity(len(V)))`，LLL 后去掉首列得到关系系数向量 `B`。
3. 第二轮格：取 `B[:len(V)-2]` 乘以 `k` 后转置，拼单位阵，再 LLL，筛选首块全为 0 的短向量（得到关系之间的关系）。
4. 枚举 `s,t ∈ {0..3}` 组合两条关系 `T = s*B[0] + t*B[1]`，取 `a1,a2,a3 = T[:3]`，计算 `g = gcd(a1*hints[1] - a2*hints[0], n)`。
5. 若 `1 < g < n` 且 `n % g == 0`，得到素因子；`p = g`、`q = n // p`，计算 `d = inverse(e, (p−1)(q−1))` 解密。
6. 未命中时增大 hint 数量、调整 `k` 或扩大 `s,t` 枚举范围重试。

## PoC

```python
import itertools
from Crypto.Util.number import long_to_bytes, inverse

V = hints[:10]
k = 2**800
M = Matrix.column([k * v for v in V]).augment(Matrix.identity(len(V)))
B = [b[1:] for b in M.LLL()]
M = (k * Matrix(B[:len(V)-2])).T.augment(Matrix.identity(len(V)))
B = [b[-len(V):] for b in M.LLL() if set(b[:len(V)-2]) == {0}]

for s, t in itertools.product(range(4), repeat=2):
    T = s * B[0] + t * B[1]
    a1, a2, a3 = T[:3]
    g = gcd(a1 * hints[1] - a2 * hints[0], n)
    if 1 < g < n:
        print('find!', g, s, t)
        p, q = g, n // g
        d = inverse(e, (p - 1) * (q - 1))
        print(long_to_bytes(int(pow(enc, d, n))))
        break
```

## 变体与关联

- 已知系数/同余残差的直接 GCD：见 [[crypto-rsa-hint-difference-gcd-factorization]]。
- 两条小系数 hint 的配对枚举：见 [[crypto-rsa-two-linear-hints-small-coefficient-gcd]]。
- 两条 `a·p+q`、`p+b·q` 形式的低比特枚举 + LLL：见 [[crypto-rsa-linear-combination-leak-product-zero-lll]]。
- 变体：hint 可带噪声（转近似 GCD/格）、系数可换更短位宽、组合可扩展为三条以上关系联立；`k` 的取值要大于系数范数以保持短向量语义。

## 检测与防御

- 防御：不要在协议/题目输出中以任何线性组合形式暴露 `p、q` 的派生值；若必须提供校验数据，确保系数未知且充分大、hint 数量不足以支撑格攻击。
- 检测：密钥/协议输出出现大量同模的线性相关值（多组 hint 两两组合能产生与 `n` 的非平凡公因子）即为泄露信号，可用 LLL 批量筛查。
