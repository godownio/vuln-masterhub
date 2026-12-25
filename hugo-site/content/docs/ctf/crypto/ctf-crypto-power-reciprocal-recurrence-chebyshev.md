---
id: ctf-crypto-power-reciprocal-recurrence-chebyshev
title: 已知 x+x⁻¹ mod M 求 x^n+x⁻ⁿ：Chebyshev/Lucas 型递推 X_{a+b}=X_aX_b−X_{|a−b|} 与记忆化快速计算
type: scenario
domain: ctf
path: ctf/crypto
technique: power-reciprocal-recurrence-chebyshev-fast-compute
tags:
- crypto
- ctf
- chebyshev
- lucas-sequence
- recurrence
- modular-arithmetic
- memoization
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1127
  verified_at: '2026-12-13T07:14:42+08:00'
  notes: 已对照原文全文及9张截图核对，X_{a+b}=XaXb-X|a-b|恒等式与原文递归代码一致，小模数自检通过，无比赛名
url: /docs/ctf/crypto/ctf-crypto-power-reciprocal-recurrence-chebyshev/
draft: false
kb_aliases:
- x^n+x^{-n} 递推
- Chebyshev 递推
- Lucas 序列快速计算
- 模幂和递推
- k=x+x^-1 求 Xn
- 记忆化递归快速幂
---

## 一句话结论

给定模数 M、巨大指数 n 与 `k = x + x⁻¹ mod M`，要求 `x^n + x⁻ⁿ mod M` 时，不需求出 x：定义 `X_i = x^i + x⁻ⁱ`（X₀=2、X₁=k），利用恒等式 `X_{a+b} = X_a·X_b − X_{|a−b|}` 把下标折半递归，配合记忆化（如 `functools.cache`）即可在 O(log n) 级别内算出 X_n；`|a−b|=0` 时用 `X_n = X_{n/2}² − 2` 化简。

## 原理

- **恒等式来源**：`(x^a + x⁻ᵃ)(x^b + x⁻ᵇ) = x^{a+b} + x⁻⁽ᵃ⁺ᵇ⁾ + x^{a−b} + x⁻⁽ᵃ⁻ᵇ⁾ = X_{a+b} + X_{a−b}`，移项即 `X_{a+b} = X_a·X_b − X_{a−b}`。这是 Chebyshev 多项式 `T_n((x+x⁻¹)/2)` 在模环上的同一递推，也等价于 Lucas 序列 `V_n(k,1)`。
- **折半拆分**：取 `a = ⌊n/2⌋`、`b = ⌈n/2⌉`，则 `c = |a−b| ∈ {0,1}`：n 偶时 c=0，`X_n = X_{n/2}² − 2`（因 X₀=2）；n 奇时 c=1，`X_n = X_{(n−1)/2}·X_{(n+1)/2} − X₁`。递归下标每次约减半。
- **记忆化是关键**：朴素递归会对同一批下标反复求值，规模爆炸；用 `@cache`/字典记录已算结果后，不同下标只有 O(log n) 个，总计算量约为 O(log² n) 次模乘，n≈10¹⁷ 也能在秒级完成。原文明确指出去掉缓存则无法算出结果。
- **边界**：要求 x 在模 M 下可逆（`gcd(x, M)=1`），否则 x⁻¹ 不存在；CTF 中由出题构造保证。k 只是 `x + x⁻¹`，无法直接从中解出 x（除非解二次方程），递推正是绕过这一点。
- **替代实现**：递推等价于矩阵快速幂 `[[k,−1],[1,0]]^n` 的第 (0,0) 项（X_n = 2T_n(k/2)），也可用快速幂计算；记忆化递归更直观。

## 触发条件

- 题目给出 M、很大的 n 与 `k = x + x⁻¹ mod M`（可能还给出 x^n 或 x⁻ⁿ 的其它组合）。
- 求解目标是 `x^n + x⁻ⁿ mod M` 或同族幂和/Chebyshev 值。
- x 与 M 互素，模逆存在。
- 直接对未知 x 做快速幂不可行（x 未知）。

## 利用步骤

1. 确认形式：若目标可写成 `x^n + x⁻ⁿ`，且给出 x 与 x⁻¹ 的和（或差/积等可通过恒等式转成和），即适用本递推。
2. 初始化 `X0 = 2`、`X1 = k mod M`。
3. 写递归 `getX(i)`：若 i==0 返回 2；i==1 返回 k；否则 `a=i//2, b=i−a, c=abs(a−b)`；c==0 时返回 `(getX(a)**2 − 2) % M`，否则返回 `(getX(a)*getX(b) − getX(c)) % M`。
4. 加记忆化（`@cache` 或数组），可选先用小下标验证：`X2 = k²−2`、`X3 = X2·k − k`。
5. 计算 `X_n`，按题面格式提交（原文把结果的十进制串直接作为 flag 内容）。
6. 若目标是指数差/混合（如 x^n − x⁻ⁿ），用 `X_{a−b}` 或 `x^n − x⁻ⁿ = (x−x⁻¹)·U_{n−1}` 另行换算。

## PoC

小模数自检（x=3, M=11：x⁻¹=4、k=7、n=5 时 x⁵=1、x⁻⁵=1，答案应为 2）：

```python
from functools import cache

def solve(M, n, k):
    k %= M
    @cache
    def X(i):
        if i == 0:
            return 2
        if i == 1:
            return k
        a = i // 2
        b = i - a
        c = abs(a - b)
        if c == 0:
            return (X(a) * X(a) - 2) % M
        return (X(a) * X(b) - X(c)) % M
    return X(n)

print(solve(11, 5, 7))          # 2
# 大数样本直接调用 solve(M, n, k)，递归深度 O(log n)
```

## 变体与关联

- 变体：给出 `x − x⁻¹` 时用 `Y_n = x^n − x⁻ⁿ` 的递推 `Y_{a+b} = Y_a·Y_b + Y_{a−b}`（符号相反），或先用 `(x+x⁻¹)² − (x−x⁻¹)² = 4` 换算。
- 变体：矩阵快速幂 `[[k,−1],[1,0]]^n` 或 Chebyshev 多项式展开，适合不允许递归/需要常数内存的实现。
- 关联 [[crypto-rsa-pollard-pminus1-smooth-prime]]：同属模运算/数论技巧，但本卡处理序列递推而非分解。
- 边界：M 为合数时只要所有中间值取模即可，恒等式与 M 的素性无关；x 不可逆时需改用多项式环上的表达式。

## 检测与防御

- 出题视角：这类题只要 k 与 M 给出，递推即可在多项式时间内求解，不构成密码学安全边界；若要让 x 不可恢复，应只给单向函数结果并在安全群上定义。
- 解题视角：看到 `x + 1/x`、`x^n + 1/x^n`、Chebyshev/Lucas 形式，优先尝试折半递推 + 记忆化，而不是解二次方程或暴力指数。
