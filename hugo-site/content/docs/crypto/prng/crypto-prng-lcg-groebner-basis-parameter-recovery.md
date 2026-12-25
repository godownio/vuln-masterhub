---
id: crypto-prng-lcg-groebner-basis-parameter-recovery
title: Gröbner 基解 LCG 未知参数：两步单乘数 LCG 在 ZZ 上求基恢复 a/b/n，三项递推 LCG 在 Zmod(n) 上线性化恢复 a/b/c
type: scenario
domain: crypto
path: crypto/prng
technique: lcg-groebner-basis-parameter-recovery
tags:
- crypto
- prng
- lcg
- groebner
- polynomial-ideal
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
  verified_at: '2026-12-10T10:19:35+08:00'
  notes: 已对照原文全文核对，Dragon Knight 单乘数未知模数与 cazy 三项递推两个变体的方程、PoC、flag 均与原文一致；原文 0 图；无来源泄漏；crypto 场景不适用 affected_versions
url: /docs/crypto/prng/crypto-prng-lcg-groebner-basis-parameter-recovery/
draft: false
kb_aliases:
- Gröbner 基解 LCG
- Ideal.groebner_basis LCG
- 多项式理想恢复 LCG 参数
- 三项 LCG 参数恢复
- LinearEquations LCG
---

## 一句话结论

当 LCG 的参数未知但能拿到足够多组连续输出时，不必用差分 GCD：把每条递推关系 `x_{i+1} = a·x_i + b (mod n)`（或三项 `x_{i+1}=a·x_i+b·x_{i-1}+c (mod n)`）连同未知参数一起当作多项式方程，在 Sage 中对理想调用 `Ideal.groebner_basis()`，约化基会直接给出 `a,b,n`（未知模数场景在 `PolynomialRing(ZZ)` 中取常数项）或 `a,b,c` 的线性解（已知模数场景在 `Zmod(n)` 中取值），由此恢复种子/flag。

## 原理

- **把参数当变量**：LCG 递推 `v_i = (a·v_{i-1}+b) mod n` 等价于整系数方程 `a·v_{i-1}+b-v_i = k_i·n`（k_i 为整数商）。在 `PolynomialRing(ZZ)` 中把 `a,b,n` 当作未知量建立方程 `a·v_{i-1}+b-v_i`（忽略商项——原文直接以该式建理想，因为解出的基会把 `n` 也确定下来），多组输出联立构成理想 `I`。
- **ZZ 上求基取常数项**：`I.groebner_basis()` 约化后得到形如 `n - N0`、`a - A0`、`b - B0` 的多项式（或等价的首一形式），每个基多项式的常数项即对应参数值；原文 `res=[x.constant_coefficient() for x in I]`，`n=res[2]`、`a=-res[0]%n`、`b=-res[1]%n`。
- **两步生成函数的情形**：若每次 `generate()` 内部做两次 LCG 更新，连续输出仍满足一次仿射递推，但系数变为 `A=a²`、`B=ab+b`；以 `a,b` 为变量建式求解后得到的是 A/B（即恢复出的"a、b"），用它反推种子即可（原文注释 `#a = A^2 , b = ab+b`）。
- **已知模数的三项递推**：`x_{i+1} = a·x_i + b·x_{i-1} + c (mod n)`，n 已知、`a,b,c` 未知（如 flag 的 24 字节三切分，且均小于 n）。在 `PolynomialRing(Zmod(n))` 中用 5 组输出构造三个方程，`groebner_basis()` 得到三条一次多项式 `a+a0, b+b0, c+c0`；对基多项式取 `value(0,0,0)` 的相反数即得参数，按字节拼接还原 flag。
- **为什么成立**：LCG 是仿射递推，未知参数与状态之间存在大量代数关系；Gröbner 基对多元多项式理想做确定性消元（类似非线性高斯消元），在方程数 ≥ 未知数且解唯一（或有限）时直接把理想约化为线性/单变量形式。它不依赖"模数未知→差分 GCD"这类特定技巧，对多项递推同样有效。
- **边界**：未知模数场景在 `ZZ` 上计算需要输出足够多且无零因子干扰；已知模数场景要求参数满足 `a,b,c < n`、方程线性无关；递推阶数升高会增大基的计算量。

## 触发条件

- 已知/可获取足够多的连续 LCG 输出，未知量数量不超过独立方程数（两项递推需 ≥3 组、三项递推 ≥4-5 组输出）；
- 单乘数场景模数 `n` 未知（各输出为整数，无需取模原语）；三项场景 `n` 已知、参数小于 `n`；
- 输出为完整状态（无截断/无噪声）；参数空间足够小（如 flag 字节、247-bit 素数）保证解唯一；
- 可运行 Sage（`PolynomialRing(ZZ)` / `PolynomialRing(Zmod(n))` + `Ideal.groebner_basis()`）。

## 利用步骤

1. 收集连续输出 `v`（两项 LCG 至少 3 组，三项 LCG 至少 4 组）。
2. 单乘数未知模数：`R.<a,b,n> = PolynomialRing(ZZ)`，构造 `F = [a*v[i-1]+b-v[i] for i in 1..len(v)-1]`；`I = Ideal(F).groebner_basis()`；从常数项取 `n,a,b`。
3. 用恢复的 `(a,b,n)` 反解种子：若首次输出不是种子本身，按 `x ← (x-b)·a^{-1} mod n` 逆向迭代（原文最多 0x10000 步），在迭代中检测 `flag` 字样。
4. 三项递推：`PR.<a,b,c> = PolynomialRing(Zmod(n))`，构造 `a*d[i]+b*d[i-1]+c-d[i+1]` 三个方程；`Ideal(...).groebner_basis()` 取每个基多项式 `value(0,0,0)` 的相反数，得到 a/b/c。
5. 把 `a,b,c` 按大端转字节拼接即得 flag（原文 `bytes.fromhex(hex(mi)[2:])`）。

## PoC

```python
# 单乘数 LCG，a、b、n 全未知（Dragon Knight CTF 风格）
v = [5944442525761903973219225838876172353829065175803203250803344015146870499,
     141002272698398325287408425994092371191022957387708398440724215884974524650,
     42216026849704835847606250691811468183437263898865832489347515649912153042,
     67696624031762373831757634064133996220332196053248058707361437259689848885,
     19724224939085795542564952999993739673429585489399516522926780014664745253]
P.<a,b,n> = PolynomialRing(ZZ)
F = [a*v[i-1] + b - v[i] for i in range(1, len(v))]
I = Ideal(F).groebner_basis()
res = [x.constant_coefficient() for x in I]
n = res[2]; a = -res[0] % n; b = -res[1] % n
x, a_ = v[0], inverse_mod(a, n)
for i in range(0x10000):
    x = (x - b) * a_ % n
    if i > 0x8000 and b'flag' in long_to_bytes(int(x)):
        print(long_to_bytes(int(x)))     # flag{...}

# 三项递推 LCG，n 已知（cazy LinearEquations 风格）
d = [2626199569775466793, 8922951687182166500, 454458498974504742,
     7289424376539417914, 8673638837300855396]
n = 10104483468358610819
PR.<a,b,c> = PolynomialRing(Zmod(n))
Fs = [a*d[1] + b*d[0] + c - d[2],
      a*d[2] + b*d[1] + c - d[3],
      a*d[3] + b*d[2] + c - d[4]]
B = Ideal(Fs).groebner_basis()
m = b''.join(bytes.fromhex(hex(ZZ(-b(0,0,0)))[2:]) for b in B)
print(m)     # b'L1near_Equ4t1on6_1s_34sy'
```

## 变体与关联

- 变体：高阶递推（`x_{i+1}=Σ a_j·x_{i+1-j}+c`）同理建立带更多未知量的理想；输出截断/噪声时需先补 Coppersmith/格方法。
- 关联：`crypto-prng-lcg-parameter-recovery-delta-gcd` 用差分 `d_{i+2}·d_i-d_{i+1}²` 的 gcd 恢复模数与乘数（两项递推、未知模数的另一条路）；`crypto-prng-truncated-lcg-coppersmith-lattice-cvp`、`crypto-prng-lcg-high16-state-recovery-enumeration`（截断输出）；`ctf-crypto-multivariate-elimination-univariate-polynomial`（多元消元的同类思想）。
- 边界：`ZZ` 上直接建理想依赖输出完整且方程足够；参数非唯一（如 a 与 a+n 同解）时需按上下文筛选；计算量随未知数增多上升。

## 检测与防御

- PRNG 设计：LCG 参数与种子应作为密钥保密，且不要输出连续完整状态；对安全场景使用 CSPRNG（`secrets`/OS RNG）而非 LCG。
- 输出侧：避免直接暴露多组连续输出；必须输出时做截断并配合抗格攻击的参数（但 LCG 本质不适合安全用途）。
- 检测/审计：代码中出现 `getPrime()` 生成 LCG 参数并打印多组 `generate()` 结果、或 CTF 题面同时给多组输出与模数时，优先尝试 Gröbner/消元；Sage 脚本中出现 `Ideal(`、`groebner_basis`、`PolynomialRing(Zmod(...))` 特征。
