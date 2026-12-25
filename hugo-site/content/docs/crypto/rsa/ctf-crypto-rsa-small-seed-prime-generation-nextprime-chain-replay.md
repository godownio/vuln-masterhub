---
id: ctf-crypto-rsa-small-seed-prime-generation-nextprime-chain-replay
title: RSA 素数生成只依赖小种子：枚举 10-bit 素数重放 nextprime(p·2^10) 链分解 n
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-small-seed-prime-generation-nextprime-chain-replay
tags:
- rsa
- prime-generation
- nextprime
- seed-bruteforce
- factorization
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1119
  verified_at: '2026-12-13T05:07:09+08:00'
  notes: 已通读全文并核对 1/1 图片（math_rsa 公式图）；本卡与原文 ex咖喱棒 生成逻辑一致（getPrime(10) 种子 + nextprime(p*2^10) 确定性链），PoC 用原文 n/c/e 独立复算：第 53 个 10-bit 种子命中并解出明文（含平台标记未入卡）；无比赛名与泄漏字段
url: /docs/crypto/rsa/ctf-crypto-rsa-small-seed-prime-generation-nextprime-chain-replay/
draft: false
kb_aliases:
- givemeprime
- 素数生成爆破
- nextprime 链重放
- 10bit 种子素数
- p*2^10 nextprime
- 可预测素数生成
---

## 一句话结论

当素数生成函数以极小的随机种子（如 `getPrime(10)` 的 10-bit 素数）为输入、之后只是确定性地反复 `p = nextprime(p * 2**10)` 直到达到目标位数时，最终素数完全由种子决定；枚举全部 10-bit 素数（约 75 个），按同样逻辑重放这条链，用 `n % p == 0` 筛选即可分解 n。

## 原理

- **生成逻辑**：`p = getPrime(x)`（本例 x=10，即种子取 `[2^9, 2^10)` 内的素数）；`while p.bit_length() <= 512: p = nextprime(p * 2**10)`。每次迭代把 p 左移 10 位（乘 1024）再取下一个素数，循环到超过 512 bit（最终 p 约 522 bit）。
- **为什么可枚举**：`nextprime` 是确定性函数，循环内没有新的随机量，因此给定种子 s，最终素数 f(s) 可被任何人精确重放。`getPrime(10)` 的种子空间只有 2^9–2^10 之间的素数（约 75 个），等价于用几十次尝试穷举掉生成 512+ 位素数的全部随机性。
- **筛选**：对每个候选 f(s) 计算 `n % f(s)`，非零即排除；命中即得到因子 p，`q = n // p`，再按标准 RSA 求 `d = e^{-1} mod (p-1)(q-1)` 解密。
- **容易忽略的点**：生成器第二轮起用的是 `nextprime(p * 2**10)` 而不是直接 `p * 2**10`，重放时必须完全照抄 nextprime 语义（不同库对 nextprime 的边界处理可能不同，最好使用与出题脚本相同的库，如 sympy）。
- **种子位数决定成本**：若 getPrime 的位数是 10，枚举约 75 次；若是 20/24 位，仍可枚举到百万级；只有种子接近真实素数位长时才不可行。

## 触发条件

- 题目提供素数生成脚本或可推断生成方式，且初始随机种子的位数很小。
- 生成循环内部为确定性操作（nextprime、固定移位等），没有额外随机数/时间戳参与。
- 题目给出 n（及 e、c），需要分解 n。
- 能复现与生成脚本一致的 nextprime 行为。

## 利用步骤

1. 读生成脚本：确定种子位数、移位/乘法常数、循环终止条件与使用的 nextprime 实现。
2. 枚举该位数的全部素数作为种子（如 `p0 = nextprime(2**9)` 循环到 `< 2**10`）。
3. 对每个种子按原逻辑重放：`p = seed; while p.bit_length() <= 512: p = nextprime(p * 2**10)`。
4. 用 `n % p == 0` 筛选命中；必要时 `is_prime(p)`、`n // p` 二次确认。
5. 标准 RSA 解密（e 可能是 65537 或 `2**32+1` 等），`long_to_bytes` 取明文并检查格式。

## PoC

```python
from sympy import nextprime, isprime
from Crypto.Util.number import inverse, long_to_bytes

n, e, c = ...   # 题目给出
for seed in range(2**9, 2**10):
    if not isprime(seed):       # 等价于 getPrime(10) 的取值空间
        continue
    p = seed
    while p.bit_length() <= 512:
        p = nextprime(p * 2**10)
    if n % p == 0:
        q = n // p
        d = inverse(e, (p - 1) * (q - 1))
        print(long_to_bytes(pow(c, d, n)))
        break
```

说明：`is_prime` 可用 sympy 或先筛出该区间素数表；本卡按原文实例本地重放过（约 53 个种子内命中并解出明文）。

## 变体与关联

- 变体：移位/乘法常数可改（如 `p*2**8`、`p*3`、`p<<k`），按脚本照抄即可。
- 变体：多个素数都用同一函数生成（p、q 各自种子），分别枚举并组合验证 n。
- 变体：种子是时间戳/进程号等可预测值，空间同样可枚举。
- 关联：[[crypto-rsa-consecutive-prime-chain-nextprime-product]]（由链中一个已知素数双向重建 nextprime 链）。
- 关联：[[crypto-rsa-permutation-count-nextprime]]（素数由可计算的组合数再取 nextprime 得到）。
- 边界：循环内若混入真随机数或种子位长接近目标素数位长，枚举失效。

## 检测与防御

- 防御：素数必须来自 CSPRNG 的完整位长随机（直接 `getPrime(512)` 或 `secrets`），不要用"小种子 + 确定性扩展"构造大素数。
- 防守/检测：审计生成脚本中 hardcode 的小范围随机源、固定移位链条与 nextprime 循环；n 可被大量预计算候选整除即说明素数空间过小。
