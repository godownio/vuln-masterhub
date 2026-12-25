---
id: ctf-crypto-lwe-small-error-babai-cvp-mixed-radix-flag
title: 小误差 LWE 多方程：qI/A 构造格用 Babai 最近向量恢复 s，再按 65537 进制还原明文
type: scenario
domain: ctf
path: ctf/crypto
technique: lwe-small-error-babai-cvp-recovery
tags:
- crypto
- lwe
- lattice
- cvp
- babai
- lll
- mixed-radix
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1158
  verified_at: '2026-12-13T13:15:05+08:00'
  notes: 已对照原文LinearARTs题核对；还原A=D^{-1}(AA·P^{-1})、取325行构造[[qI,0],[A^T,I]]、LLL+Babai最近向量、Zmod(q) solve_right、65537进制小端累加还原明文，与原文WP一致；与Kannan embedding既有卡为不同解法，无重复
url: /docs/ctf/crypto/ctf-crypto-lwe-small-error-babai-cvp-mixed-radix-flag/
draft: false
kb_aliases:
- LWE CVP
- Babai 最近向量
- 最近平面算法
- A s + e = b 求解
- 小误差 LWE
- 65537 进制还原
---

# 一句话结论

已知 `b = A·s + e (mod q)`，A 为 m×n 且 m≫n、误差 e 的每个分量远小于 q 时，把 `[[qI, 0], [Aᵀ, I]]` 的格用 LLL 约减，对目标 b 求 Babai 最近向量即得 `b−e`，再解模 q 线性方程组恢复 s；若明文按 65537 进制小端编码在 s 中，再逐位累加还原字节。

# 原理

- **最近向量形式**：寻找 s 使 `A·s ≡ b−e (mod q)` 且 e 很小，等价于在格 `L={Aᵀ·s + q·z}` 中找离 b 最近的向量 `b−e`。误差小 ⇒ 最近向量大概率唯一，且就是由真实 s 生成的格点。
- **格构造**：取 `m×(m+n)` 或 `(m+n)×m` 的基 `[[qI_m, 0], [Aᵀ, I_n]]`（把 `qI` 约束模数、`Aᵀ` 把 s 映射进格）；LLL 约减后基向量变短，Babai 最近平面算法在这组好基上给出的近似最近向量误差远小于 q，可直接把 `res` 当作 `A·s`。
- **方程多于未知数**：m 远大于 n（如 625 行、25 个未知数），冗余方程压低噪声影响，使 Babai 在约减基上的近似解恰好落在真实格点上；原文实测取前 325 行即可解。
- **解线性方程组**：`res ≡ A·s (mod q)`，在 `Zmod(q)` 上 `M.solve_right(res)` 得到 s 的每个分量。
- **混合进制还原**：s 的每个分量是明文整数在 q=65537 进制下的“数字”（`f = Σ s[i]·q^i`，小端），不是整数字节串；必须按 `Σ t[i]·q^i` 累加后才能 `long_to_bytes`。
- **前置的矩阵混淆还原**：题目若给出 `AA = A·D·P`（D 对角、P 置换矩阵且均已知），先 `A = D⁻¹·(AA·P⁻¹)`（Sage 中 `PM.solve_left(AA)` 再 `D.solve_left(...)`）即可还原 A；这只是线性代数前置步骤。

# 触发条件

- 有大量 `(A, b, q)` 方程，m 明显大于 n，误差界远小于 q/2。
- 误差分布已知且小（如每分量 0..255，q=65537）。
- 能运行 Sage（IntegerLattice、LLL、Babai_closest_vector）。

# 利用步骤

1. 按题目关系还原 A、b（若有 D、P 混淆，先做 `solve_left` 反乘）。
2. 取足够多的行（m≫n；原文用 325 行试通），构造 `[[qI,0],[Aᵀ,I]]` 的格。
3. LLL 约减后求 `Babai_closest_vector(reduced_basis, gram_schmidt, b)`。
4. 在 `Zmod(q)` 上解 `M.solve_right(res)` 得到 s 向量。
5. 按小端 q 进制累加 `sum(t[i]*q^i)` 后转字节得到明文/flag；验证各分量范围与误差界。

# PoC

```sage
m, n, q = 325, 25, 65537
A_values = A[:m, :n]
b_values = b[:m]
AA = matrix(ZZ, m + n, m)
for i in range(m):
    AA[i, i] = q
for x in range(m):
    for y in range(n):
        AA[m + y, x] = A_values[x][y]
lattice = IntegerLattice(AA, lll_reduce=True)
gram = lattice.reduced_basis.gram_schmidt()[0]
res = Babai_closest_vector(lattice.reduced_basis, gram, vector(ZZ, b_values))
R = IntegerModRing(q)
s = Matrix(R, A_values).solve_right(res)
f = sum(Integer(s[i]) * q^i for i in range(len(s)))
print(long_to_bytes(f))   # 明文按 65537 进制小端编码
```

说明：结构取自原文 WP（含混淆矩阵还原与 325 行子集选择），PoC 未在本机复跑。

# 变体与关联

- **误差更小/维数更低**：可改用 Kannan embedding（`[[qI,0,0],[Aᵀ,I,0],[-bᵀ,0,c]]` 短向量）求解，见 [[ctf-crypto-lll-hidden-short-vector-kannan-embedding-lwe]]。
- **编码变体**：明文可能按其他进制/自定义字母表编码；先按题面函数（如 q=65537 的逐位取整）逆推，再做字节转换。
- **关联**：[[ctf-crypto-subset-sum-known-prefix-lll-cvp]]（CVP 在子集和问题的用法）、[[ctf-crypto-agcd-sda-lattice-small-error-recovery]]（小误差线性结构恢复）。
- **边界**：误差过大、m 不足、q 太小导致 Babai 近似解偏离真实格点；可增加方程数、换 BKZ 或改用 embedding。

# 检测与防御

- **CTF 侧认知**：LWE 参数（维数 n、模数 q、误差界、方程数 m）取得过小（如 n=25、q=65537、误差 8 bit、m=625）时，CVP/Babai 或 embedding 都能恢复秘密；设计题目应从标准安全参数出发。
- **实现侧**：不要复用“矩阵混淆 + 小误差”自以为安全的组合；混淆若用已知矩阵（对角/置换）可被直接反乘消去，安全性应只依赖格的困难性。
