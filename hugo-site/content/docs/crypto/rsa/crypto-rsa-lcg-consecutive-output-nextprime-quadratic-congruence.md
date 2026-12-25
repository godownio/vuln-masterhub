---
id: crypto-rsa-lcg-consecutive-output-nextprime-quadratic-congruence
title: RSA 两素数由 LCG 相邻输出经 nextprime 生成且 LCG 参数公开：枚举素数间隔后在模 P 下解二次方程恢复因子
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-lcg-consecutive-output-nextprime-quadratic-congruence
tags:
- crypto
- rsa
- lcg
- nextprime
- factorization
- quadratic-residue
- tonelli-shanks
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1151
  verified_at: '2026-12-13T11:45:55+08:00'
  notes: 已对照原文全文与 img/01-03 核对；LCG 相邻输出+nextprime 构造、模 P 二次同余与回绕消项推导复算无误；PoC 与原文 wp 思路一致；未填 affected_versions 正确
url: /docs/crypto/rsa/crypto-rsa-lcg-consecutive-output-nextprime-quadratic-congruence/
draft: false
kb_aliases:
- LCG 生成 RSA 素数
- 线性同余相邻输出 nextprime 模数
- 二次方程模 P 分解 n
- 公开 LCG 参数分解 RSA
- nextprime 间隔枚举加二次剩余
---

## 一句话结论

若 RSA 的 p、q 由同一条 LCG 的相邻输出 x、x′=(a·x+b) mod P 经 nextprime 得到（p=x+k1、q=x′+k2，k 为素数间隔），且 LCG 参数 (P,a,b) 随公钥一起公开，则枚举小间隔 k1、k2，对每个组合在模 P 下解一元二次同余 `a·x² + (b+k2+a·k1)·x + k1(b+k2) − n ≡ 0 (mod P)`，用 Tonelli-Shanks 求出 x 的候选后令 p= x+k1 并验证 n % p，即可分解 n 并解密。

## 原理

- **生成结构**：LCG 递推 `x′ = (a·x + b) mod P`，两个素数取相邻输出再 nextprime：`p = x + k1`、`q = x′ + k2`，其中 k1、k2 是素数间隔。
- **间隔可枚举**：由素数定理，N 位附近素数平均间隔约 ln N；对 1024 位素数间隔通常在几百量级，实际很少超过约 1500，因此 k1、k2 可以小范围穷举。
- **构造同余**：`n = (x+k1)(x′+k2)`。模 P 下 `x′ ≡ a·x + b`，所以
  `n ≡ (x+k1)(a·x + b + k2) (mod P)`。
  注意 x′ 计算时即使发生 `a·x+b ≥ P` 的回绕，回绕项是 P 的整数倍，在模 P 下同样消失——因此枚举 k2 的解法不需要“未回绕”假设。
- **化为二次方程**：展开并移项得
  `a·x² + (b + k2 + a·k1)·x + (k1(b+k2) − n) ≡ 0 (mod P)`。
  令 B = b + k2 + a·k1、C = k1(b+k2) − n，判别式 Δ = B² − 4aC mod P。P 为素数：先用欧拉判别 `Δ^((P−1)/2) mod P` 判断 Δ 是否为二次剩余，再用 Tonelli-Shanks（P ≡ 3 mod 4 时直接 `Δ^((P+1)/4) mod P`）求平方根，得 `x = (−B ± √Δ)·(2a)⁻¹ mod P`。
- **为什么根就是 x**：LCG 输出满足 0 ≤ x < P，模 P 的根唯一落回真实 x；候选 `p = x + k1` 用 `n % p == 0` 验证，每轮最多 4 个候选。
- **回绕情形的等价性**（本手的核心）：设 x′ = a·x + b − mP，则
  `n = (x+k1)(a·x + b + k2 − mP) ≡ (x+k1)(a·x + b + k2) (mod P)`，
  −mP·(x+k1) 项被模 P 消掉，所以无论回绕多少次，枚举 (k1,k2) 后解出的同余根都正确。

## 触发条件

- RSA 素数生成使用 LCG（或任何仿射递推）的连续输出再加 nextprime / 小增量函数，且攻击者拿到递推参数 (P,a,b)——例如程序把 LCG 构造参数当“公钥”打印。
- 素数间隔落在可枚举范围（按位数估上界，1024 位取几千以内；原文实际按 1000 左右枚举）。
- P 为素数且 gcd(2a, P)=1（正常 LCG 参数一般满足），判别式可开方时才有根，非剩余直接跳过。

## 利用步骤

1. 收集 P、a、b、n、e、c；按素数位长确定 k1、k2 的枚举上界（如 0..1500 或按题目 gap 分布截取）。
2. 对每组 (k1, k2)：
   - B = (b + k2 + k1·a) mod P，C = (k1·(b + k2) − n) mod P；
   - Δ = (B² − 4·a·C) mod P；用欧拉判别筛掉非二次剩余；
   - 求 √Δ 得两根 r、P−r，分别算 x = (−B ± r)·(2a)⁻¹ mod P；
   - 候选 p = x + k1，验证 n % p == 0，命中即得因子。
3. q = n // p，d = e⁻¹ mod (p−1)(q−1)，m = c^d mod n 解出明文。
4. 可选剪枝：先对较大的一维（k1 或 k2）排序枚举，命中即停；或利用已知明文格式对候选做一次快速试解验证。

## PoC

```python
from sympy.ntheory.residue_ntheory import nthroot_mod

# 已知：LCG 参数 P, a, b 与模数 n
for k1 in range(0, 1500):
    for k2 in range(0, 1500):
        B = (b + k2 + k1 * a) % P
        C = (k1 * (b + k2) - n) % P
        roots = nthroot_mod((B * B - 4 * a * C) % P, 2, P, all_roots=True) or []
        for r in roots:
            x = (-B + int(r)) * pow(2 * a, -1, P) % P
            pc = x + k1
            if pc > 1 and n % pc == 0:
                p = pc
                q = n // p          # 分解完成
                print("factor", p)
```

玩具参数已验证：k1、k2 在 0..150 枚举可命中，且 `a·x+b ≥ P` 的回绕情形同样成功。复杂度为 O(K1·K2) 次模乘加至多同量级二次剩余运算，千级上界在 1024 位模数下可接受。

## 变体与关联

- 若确认没有回绕且已知 k1，可把 n 视为关于 x 的整数二次方程直接用求根公式开方（原文图片中的推导），但它隐含 `a·x+b < P`；模 P 的同余解法对回绕同样成立，更通用。
- 同类 nextprime 间隔爆破但关系不同：`crypto-rsa-nextprime-product-gift-discriminant-factor`（gift 给出 nextprime 乘积，用判别式与 GCD）、`crypto-rsa-nextprime-unknown-small-multiplier-enumeration`（q=nextprime(k·p+b)，枚举乘数）——本卡两素数之间是 LCG 仿射关系，且利用 LCG 模数 P 作为解方程的模。
- LCG 输出预测、参数恢复属于 crypto/prng 的卡片范畴；本卡是 RSA 素数生成的构造缺陷，落 crypto/rsa。

## 检测与防御

- 审计密钥生成代码：素数相关随机数是否来自 LCG/线性同余等可预测 PRNG，是否 nextprime(小随机数)，生成参数是否被打印或随公钥泄露。
- 防御：RSA 素数必须用 CSPRNG（secrets/getrandom）独立生成，不公开生成器参数；对自研 keygen 做结构检查（素数与其“来源值”的间隔异常集中即说明有结构）。
- 检测：拿到 (n, P, a, b) 可直接按上式重放同余关系；即使没有参数，若已知 n 的因子，也可检查 p 与 a·q+b 的模 P 对齐关系以确认生成缺陷。
