---
id: ctf-crypto-rsa-cubic-roots-prime-factors-rabin-crt
title: easymath：N 隐藏为三次方程三根之积，解多项式得三个素数后模平方根 + CRT 恢复明文
type: scenario
domain: ctf
path: ctf/crypto
technique: ctf-cubic-roots-as-prime-factors-modsqrt-crt
tags:
- ctf
- crypto
- rsa
- rabin
- polynomial
- factoring
- modular-sqrt
- crt
severity: medium
confidence: high
cve: []
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1080
  verified_at: '2026-12-12T15:37:25+08:00'
  notes: 已对照原文并复算：多项式三根确为素数且积等于常数项，CRT八组中可解出可读flag；原稿b flag单引号过滤改为可打印格式判断；标题别名正文无比赛名
url: /docs/ctf/crypto/ctf-crypto-rsa-cubic-roots-prime-factors-rabin-crt/
draft: false
kb_aliases:
- easymath
- 三次方程根 RSA
- 多项式根分解模数
- 模平方根 CRT
- Rabin 多素数解密
---

## 一句话结论

题目给出一个三次多项式与密文 c，模数 N 并未直接给出，而是三个整数根（三个素数）的乘积：先用 sympy `solve` 解出三次方程的根得到 n0/n1/n2，再对 c 在每个素数下求模平方根（e=2、p≡3 mod 4 时直接 `c^((p+1)/4)`），对 2³ 组根做 CRT 组合，枚举 `long_to_bytes` 结果符合题面 flag 格式（可打印、含花括号并以其结尾）的那组即明文。

## 原理

- **模数是多项式的根之积**：题目的多项式形如 `x^3 - S·x^2 + P·x - Q`，其三个根就是三个素数因子；由韦达定理，三根之积等于常数项的相反数（本例即 `Q`），所以 `N = n0·n1·n2 = Q` 可从多项式直接得到，但**要分别对每个素数取模就必须解出单根**。
- **解三次方程得因子**：系数均为整数、根为整数素数，`sympy.solve(polynomial, x)` 可直接返回三个根，因而绕过了常规大整数分解。
- **e=2 的模平方根**：密文满足 `c ≡ m² (mod N)`，即多素数 Rabin。分别求 `m mod n_i`：若 `c` 在该素数是二次剩余（`pow(c,(p-1)//2,p)==1`）且 `p ≡ 3 mod 4`，则平方根为 `±c^((p+1)//4) mod p`；每个素数两个候选。
- **CRT 组合**：三个素数各 2 个候选，共 8 组；用 CRT 合出 8 个 `m mod N`，逐个转字节，含 `flag{` 的即明文。为什么可行：明文平方模每个素数都成立，真实明文必在 8 个组合中，其余组合对应"混合"根。
- **前提**：e=2；三个模数两两互素（素数满足）；明文小于 N。若 `p ≡ 1 mod 4` 或 e≠2，需要 Tonelli-Shanks/AMM 等一般开方。

## 触发条件

- CTF 题目给出的多项式系数可展开，三个根为（整数）素数因子，且加解密使用 e=2 的平方/Rabin 形式。
- 已知密文 c 与多项式（或可通过题干推导出多项式）。
- 三个素数均满足可快速开方的条件（本例 p≡3 mod 4），或可用一般算法求根。

## 利用步骤

1. 用 sympy 解三次方程，得到 n0、n1、n2（验证三者乘积等于多项式常数项 Q）。
2. 对每个素数 p 判断 `pow(c,(p-1)//2,p)` 是否为 1，是则计算 `r=pow(c,(p+1)//4,p)`，候选为 `r` 与 `p-r`。
3. 用 `itertools.product` 枚举 8 组根组合，`sage.all.crt` 合成 `m mod N = n0·n1·n2`。
4. `long_to_bytes(m)` 检查是否符合题面 flag 格式（如全可打印、含 `{` 并以 `}` 结尾），命中即输出；原文示例用 `b'flag{'` 过滤，实际需按题面前缀替换。

## PoC

```python
from sympy import symbols, solve
from Crypto.Util.number import long_to_bytes
from sage.all import crt
from itertools import product

x = symbols('x')
# 题目多项式（系数为整数，三根即三个素数）
polynomial = x**3 - S*x**2 + P*x - Q
primes = [int(r) for r in solve(polynomial, x)]

def sqrt_mod_p(c, p):
    if pow(c, (p - 1) // 2, p) != 1:
        return []
    r = pow(c, (p + 1) // 4, p)   # 仅当 p % 4 == 3
    return [r, p - r]

roots = [sqrt_mod_p(c, p) for p in primes]
for comb in product(*roots):
    m = crt(list(comb), primes)
    flag = long_to_bytes(int(m))
    if flag.isascii() and b'{' in flag and flag.endswith(b'}'):
        print(flag.decode())
        break
```

说明：S/P/Q 与 c 取自题目数据（本例多项式常数项即 N）；脚本结构取自题解，其中根值由 `solve` 现算；题解原脚本按 `b'flag{'` 过滤，本卡改为按可打印 flag 格式判断；未在本机复跑。

## 变体与关联

- [[ctf-crypto-rsa-known-phi-multiprime-factor-and-decrypt]]：另一条多素数 RSA 路线（已知 φ 求 d 或随机平方根分解），本卡是多素数 + e=2 且因子藏在多项式根里。
- [[crypto-rsa-amm-nth-root-mod-p-unit-roots-crt]]：e 次根的一般解法（AMM），本卡是其 e=2、p≡3 mod 4 的特例。
- [[crypto-rsa-small-exponent-multiround-close-prime-crt-backtrack]]：同样用"每模数求根 + CRT 组合 + 结果筛选"的枚举框架，可作为同类题的解题模板。
- 变体：根不一定为整数时需用数值/代数方法；模数可能以 `P`（两根乘积）等形式隐藏，注意按韦达定理换算；e=2 时也可用 `nthroot_mod` 通用函数。
- 边界：明文大于 N 或有填充时需按题面处理；p≡1 mod 4 时 `(p+1)//4` 公式不成立。

## 检测与防御

- 出题/防御视角：避免把因子作为多项式根的可求解结构暴露（或改用非整数根/不可解结构）；Rabin 加密需加入冗余校验以消除 4 个候选根的歧义。
- 解题视角：见到"多项式 + 多素数 + e=2"优先尝试韦达定理与解方程；先验证根之积是否等于常数项，再枚举 CRT 组合。
