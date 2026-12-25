---
id: crypto-rsa-gcd-per-prime-reduce-amm-crt
title: RSA e 与 φ 不互素且公共因子分散在 p-1/q-1：先在模 p 下约化指数为 m^g，再对 g 的素因子用 AMM 分域开根，CRT 组合后按格式筛选
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-gcd-per-prime-reduce-amm-crt
tags:
- crypto
- rsa
- amm
- nth-root
- non-coprime
- gcd
- crt
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1147
  verified_at: '2026-12-13T11:27:38+08:00'
  notes: 已对照原文全文与3张截图核对：e与p-1/q-1公共因子分域约化加AMM加CRT的流程与脚本一致，PoC经平方根替身复跑得到4个候选与原文相同；原文flag格式已替换为通用flag格式
url: /docs/crypto/rsa/crypto-rsa-gcd-per-prime-reduce-amm-crt/
draft: false
kb_aliases:
- e 与 p-1、q-1 各有公共因子
- 模 p 约化指数后 AMM 开根
- 多公共因子 AMM 迭代
- RSA 无 gcd 校验 KeyGen
- 分域开根 CRT 多解筛选
---

## 一句话结论

当 RSA 密钥生成没有校验 `gcd(e, φ(n)) = 1`，导致 `e` 与 `p-1`、`q-1` 各存在（可能不同、可能嵌套的）公共因子时，常规求逆与“全局约化后整数开根”都不成立：应先对每个素数侧用 `g = gcd(e, p-1)` 把指数约化成 `c^{(e/g)^{-1} mod (p-1)} ≡ m^{g} (mod p)`，再在 `F_p` 内对 `g` 的素因子逐层用 AMM 求根、枚举单位根，最后把两侧候选 CRT 组合，用 `pow(m, e, n) == c` 与明文格式筛选出真实明文。

## 原理

- **为什么单侧约化**：设 `g = gcd(e, p-1)`、`e' = e/g`，则 `gcd(e', p-1) = 1`，`d' = e'^{-1} mod (p-1)` 存在。对密文 `c` 计算 `c^{d'} ≡ m^{e·d'} ≡ m^{g} (mod p)`（指数在模 `p-1` 下可约），于是问题变成“在模 `p` 下开 `g` 次根”。
- **为什么必须分域开根**：若转而把两侧一起约化到模 `n`，得到的是 `m^{gcd(e,φ)} mod n`；随机明文 `m` 的幂远大于 `n`，整数开根（`iroot`）不成立，且两侧 `g` 可能不同、`g` 还可能是多个素因子的乘积，全局方法无法处理。必须在 `F_p`、`F_q` 内分别求根。
- **AMM 的入口条件与迭代**：AMM 要求 `r | p-1`（`r` 为待开根的素数或素幂）。`g = gcd(e, p-1)` 天然满足这一点；若 `g` 是合数，就按其素因子逐层处理：每层把 `g` 除掉一个与 `p-1` 的公共因子，调用一次 AMM，并对每个根乘遍该层的单位根集合，直到指数与 `p-1` 互素。单层的数学依据是 `p-1 = r^t·s` 把 `r` 的幂逐级消去（见关联卡）。
- **多解与筛选**：模 `p` 侧共有 `gcd(e, p-1) = g1` 个根，模 `q` 侧有 `g2` 个根，CRT 后候选数为 `g1·g2`。每个候选都满足 `pow(m, e, n) == c`，只能靠明文格式（`flag{`、MD5 hex 等）或可打印性筛出真实值——本题 flag 就是 `flag{md5(m)}`，MD5 的 32 位 hex 结构可直接定位。
- **根因**：加密映射 `m ↦ m^e mod n` 在 `gcd(e, φ) > 1` 时不再单射；这是自研/教学实现的密钥生成缺陷（真实库会拒绝此类参数）。

## 触发条件

- 已知 `n`、`e`、`c`，且 `n` 可分解（小素数、弱素数、factordb 可查）；`φ(n)` 可计算。
- `gcd(e, φ(n)) > 1`，且 `p-1`、`q-1` 与 `e` 的公共因子较小或可枚举，使 AMM 的单位根枚举可行（`e` 本身可以很大，只要各侧公共因子小）。
- 明文 `m` 与 `n` 互素、`m < n`。
- 存在明文格式/前缀可用于在多解中筛选。

## 利用步骤

1. 分解 `n` 得 `p`、`q`，计算 `g1 = gcd(e, p-1)`、`g2 = gcd(e, q-1)`；若两者都为 1，走常规解密。
2. 对 `p` 侧：`ep = g1`；`cp = pow(c, inverse(e // ep, p-1), p)`，此时 `cp ≡ m^{ep} (mod p)`。
3. 在 `F_p` 内求 `cp` 的 `ep` 次根：若 `ep` 与 `p-1` 仍有公共因子则循环分解并逐层 AMM；每层结果乘遍 `r` 次单位根得到该层全部根，直至 `gcd(ep, p-1) == 1`。对每个候选断言 `pow(root, e, p) == c % p`。
4. 对 `q` 侧重复步骤 2–3。
5. 两侧根两两 CRT 得到 `m` 候选；保留 `m < n` 且 `pow(m, e, n) == c` 的，转字节按格式（如 `flag{md5hex}`）筛选。

## PoC

```python
import gmpy2, random
from Crypto.Util.number import long_to_bytes
from hashlib import md5

# 摘自 zd 结构的骨架：solve_in_subset 对单侧求 m^g 的全部 g 次根
def solve_in_subset(c, e, p):
    ep = int(gmpy2.gcd(e, p - 1))
    cp = int(pow(c, int(gmpy2.invert(e // ep, p - 1)), p))   # cp = m^ep mod p
    com_factors = []
    while gmpy2.gcd(ep, p - 1) != 1:
        com_factors.append(int(gmpy2.gcd(ep, p - 1)))
        ep //= int(gmpy2.gcd(ep, p - 1))
    roots = [cp]
    for factor in com_factors:
        nxt = []
        for r in roots:
            one = amm(r, factor, p)          # 对素因子 factor 开根（见关联卡实现）
            while True:                      # 取一个 factor 次单位根，重试到 factor 个根互不相同
                g = pow(random.randint(2, p - 1), (p - 1) // factor, p)
                batch = [one * pow(g, i, p) % p for i in range(factor)]
                if len(set(batch)) == factor:
                    break
            nxt += batch                     # 乘遍单位根
        roots = nxt
    return [r for r in roots if pow(r, e, p) == c % p]

p, q = 970868179, 1052721013
c, e = 107033510346108389, 294200073186305890
n = p * q
cands = []
for rp in solve_in_subset(c, e, p):
    for rq in solve_in_subset(c, e, q):
        m = rp + p * (((rq - rp) * pow(p, -1, q)) % q)   # CRT(rp mod p, rq mod q)
        if m < n and pow(m, e, n) == c:
            cands.append(m)

for m in cands:
    print('flag{' + md5(str(m).encode()).hexdigest() + '}')
```

说明：`amm` 实现见 AMM 开根卡；上例为按该结构改写的最小示意，候选集合中通常只有一个满足明文格式。

## 变体与关联

- 变体：`g` 为素数幂（`g = r^t`）时 AMM 一次处理多层；`g` 含多个不同素因子时逐因子迭代、每层乘单位根。
- 变体：两侧公共因子相同（`gcd(e, p-1) = gcd(e, q-1)`）时仍要分域求根——把幂次降到 1 后整数开根只在 `m^g < n` 时可用。
- 关联：[[crypto-rsa-amm-nth-root-mod-p-unit-roots-crt]]（AMM 单层算法与单位根/CRT 细节）；[[crypto-rsa-e-not-coprime-phi-reduced-inverse-root]]（`m^g < n` 时用整数开根更简单的另一路线）。
- 边界：`e` 很大且某侧公共因子很大导致单位根枚举/AMM 不可行；明文有特殊结构（如 `m` 与 `n` 不互素）应优先直接分解；无格式可筛时需额外校验（如 hex 可打印）。

## 检测与防御

- 防御：密钥生成必须断言 `gcd(e, φ(n)) = 1`（标准库已内建），不要用 `randint(1, φ)` 直接取 `e`。
- 防御：生成后做自检 `pow(pow(m, e, n), d, n) == m`；`d` 的计算必须基于 `e^{-1} mod φ` 成功。
- 检测：`gcd(e, p-1)`、`gcd(e, q-1)` 均 > 1 的密钥应直接告警并重生成；解密侧出现“分域开根 + 单位根枚举 + CRT 多解筛选”的处理逻辑。
