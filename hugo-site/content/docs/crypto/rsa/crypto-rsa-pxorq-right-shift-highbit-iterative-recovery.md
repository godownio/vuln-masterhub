---
id: crypto-rsa-pxorq-right-shift-highbit-iterative-recovery
title: RSA 已知 p^(q>>k) 与 N 的分解：高位 DFS 剪枝或商逼近迭代恢复 pbar，尾部小范围爆破，附 n>N 取模回绕修正与 Franklin-Reiter 收尾
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-pxorq-shift-highbit-iterative-recovery
tags:
- rsa
- factoring
- xor-leak
- shift-leak
- bit-pruning
- franklin-reiter
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1019
  verified_at: '2026-12-10T02:34:13+08:00'
  notes: 已对照原文核对：gift=P^(Q>>kbits) 高 kbits 位即 P 高位，qbar=(N>>(N.bit_length-2*pbar.bit_length))//pbar、qbar>>>(kbits-1)、xors 反推 pbar 的迭代式与原文推广脚本一致；ezRSA 的 n1 位数偏短/末位为2 → n=n1+N 回绕修正、Franklin-Reiter 多项式 GCD 收尾均与原文一致；PoC 完整无 sources/URL。未验证点：迭代收敛步幅（>>kbits-1）与尾部爆破范围 range(N.bit_length//kbits) 为启发式；FR 片段依赖 Sage。dedup 相关卡均为 Coppersmith/部分位类不同手法，非同链。
url: /docs/crypto/rsa/crypto-rsa-pxorq-right-shift-highbit-iterative-recovery/
draft: false
kb_aliases:
- p^(q>>kbits)
- 移位异或泄露 RSA
- ezRSA
- pbar qbar 商逼近
- RSA 高位剪枝
- shifted xor prime leak
---

## 一句话结论

已知 `N = P*Q` 和 `gift = P ^ (Q >> kbits)` 时，`gift` 的高 kbits 位就等于 P 的高 kbits 位（Q 右移后高位补 0）；从第 kbits 位起做高位→低位 DFS、以未定位低位全 0/全 1 的乘积上下界剪枝，或用「N 除以 P 的高位估计得 Q 的高位、再由 gift 反推更多 P 位」的商逼近迭代，最后对尾部落位小范围爆破，即可恢复 P、Q。

## 原理

- **高 kbits 位直接泄露**：`Q >> kbits` 的最高 kbits 位为 0，所以 `gift` 的高 kbits 位 = P 的高 kbits 位。搜索可从 P 的第 kbits 位、Q 的第 0 位（对应 gift 的第 kbits 位）开始。
- **高位 DFS 剪枝**：与 p^q 情形相同——每步按 gift 当前位枚举 `(p_i,q_{i−kbits})` 的组合（1 分两支、0 分两支），用「未定位低位全 0 的乘积 < n」与「全 1 的乘积 > n」两条界剪枝；注意把 P 已知的高 kbits 前缀带上。终止条件为 `n mod p == 0`。
- **商逼近迭代（无搜索版）**：已知 P 的高位 `pbar`，则 `Q ≈ N / pbar`——`qbar = (N >> (N.bit_length() − 2*pbar.bit_length())) // pbar` 取 Q 的高位估计；把 `qbar` 左移 `(pbits − kbits − qbar.bit_length())` 位与 gift 异或，可剥掉 Q 已知高位的贡献，从而把 `pbar` 更新到更多位；循环直至位移越界（异常退出）。`qbar` 额外右移的位数（原脚本 `>>6`，推广为 `>>(kbits−1)`，不超过 kbits）只是控制收敛步幅，最后的移位数取 `pbits − kbits − qbar.bit_length()`。
- **尾部爆破**：迭代收敛后 `pbar` 只缺最低若干位，枚举 `i ∈ [0, n.bit_length()//kbits)` 检查 `N % (pbar + i) == 0` 即得 P。
- **取模回绕修正**：若题目给的是 `pow(n, e, N)`（n 为最终 RSA 模数），解出的 `n1` 可能因 `n > N` 而是 `n mod N`——表现为结果位数偏短、末位异常（案例中结尾为 2、只有 1020 位），实际 `n = n1 + N`（补回后 1024 位）。
- **Franklin-Reiter 收尾**：flag 由已知前缀 + 未知 secret 构成（`'flag{...}'`），对 `f1 = x^e − c_secret` 与 `f2 = (prefix_bytes + 256x)^e − c_flag` 求多项式 GCD 即得 x。

## 触发条件

- P、Q 同 bit 长的 RSA 素数；泄露 `gift = P ^ (Q >> kbits)`（kbits 已知，通常 8~16）。
- 已知 N、e、c（可能还外加一两个非常规密文）；能接受尾部小范围爆破。
- `q = nextprime(reverse(p))` 十进制变体不适用本卡。

## 利用步骤

1. `pbar = gift >> (pbits − kbits)` 取 P 的高 kbits 位。
2. 选其一：
   - **DFS**：从 gift 第 kbits 位开始逐位搜索，按界剪枝，最后 `n % p == 0` 判定；
   - **迭代**：循环 `qbar = (N >> (N.bit_length() − 2*pbar.bit_length())) // pbar; qbar >>= kbits−1; xors = gift ^ (qbar << (pbits − kbits − qbar.bit_length())); pbar = xors >> (pbits − kbits − qbar.bit_length())`，直至异常退出。
3. 枚举尾部 `i`，`N % (pbar+i) == 0` 得到 P、Q。
4. 用 P、Q 恢复上层 RSA 模数：若 `c1 = pow(n, e, N)` 且解出的 n1 位数偏短/末位异常，尝试 `n = n1 + N`。
5. 对结构已知的 flag 做 Franklin-Reiter：`f1 = x^e − c2`，`f2 = (bytes_to_long(prefix + b'\x00'*i + suffix) + 256*x)^e − c3`，`GCD(f1,f2)` 迭代 0..̄i 找到非平凡因子即明文。

## PoC

```python
from Crypto.Util.number import *
import gmpy2

N = 75000029602085996700582008490482326525611947919932949726582734167668021800854674616074297109962078048435714672088452939300776268788888016125632084529419230038436738761550906906671010312930801751000022200360857089338231002088730471277277319253053479367509575754258003761447489654232217266317081318035524086377
gift = 8006730615575401350470175601463518481685396114003290299131469001242636369747855817476589805833427855228149768949773065563676033514362512835553274555294034
kbits, pbits = 16, 512
pbar = gift >> (pbits - kbits)

while True:
    try:
        qbar = (N >> (N.bit_length() - pbar.bit_length() * 2)) // pbar
        qbar = qbar >> (kbits - 1)
        xors = gift ^ (qbar << (pbits - kbits - qbar.bit_length()))
        pbar = xors >> (pbits - kbits - qbar.bit_length())
    except Exception:
        break

for i in range(N.bit_length() // kbits):
    if N % (pbar + i) == 0:
        P = pbar + i
        Q = N // P
        print('P =', P); print('Q =', Q)
        break
```

```python
# Franklin-Reiter 收尾（Sage）
PR.<x> = PolynomialRing(Zmod(n))
for i in range(50):
    f1 = x^11 - c2
    f2 = (bytes_to_long(b'flag{...}') + 256 * x)^11 - c3
    if GCD(f1, f2)[0] != 1:
        print(long_to_bytes(int(n - GCD(f1, f2)[0])))
```

## 变体与关联

- **p^q 全量泄露**：[[crypto-rsa-pxorq-lsb-pruning-factor-recovery]]；**p^q_rev**：[[crypto-rsa-pxorq-reversed-bits-two-end-pruning]]。
- **Franklin-Reiter 基础**：[[crypto-rsa-franklin-reiter-affine-related-message]]（仿射相关消息的 GCD 恢复）。
- **十进制逆序 nextprime**：[[crypto-rsa-decimal-reversal-nextprime-two-end-pruning]]（同族但位制与关系不同）。
- 迭代法对 `pbar` 初值敏感度低，只要 gift 顶部 kbits 正确即可收敛；kbits 越大越容易直接 DFS、越小迭代越省事。

## 检测与防御

- **实现侧**：不要把 P/Q 的移位异或、部分位等关系写入调试输出、题面或日志；任何「移位 + 异或」型 hint 都等价于泄露大量高位。
- **审计**：检查随机数/素数生成是否复用了同源比特或可推导关系；对非常规 `pow(n, e, N)` 型二次封装保持警惕（取模回绕不保护 n）。
- **防御**：素数独立随机生成，不复用、不派生；泄漏发生后轮换密钥。
