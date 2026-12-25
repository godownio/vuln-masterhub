---
id: crypto-prng-mt19937-indirect-mixed-leak-state-recovery
title: MT19937 间接输出恢复：next_prime 小间隙枚举 + randrange 结果反推 + 直接打印的 32 位块，拼够 624 词后预测后续 AES 密钥
type: scenario
domain: crypto
path: crypto/prng
technique: mt19937-mixed-indirect-output-state-recovery
tags:
- crypto
- prng
- mt19937
- state-recovery
- next-prime
- randrange
- enumeration
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1147
  verified_at: '2026-12-13T11:20:51+08:00'
  notes: 已对照原文全文与8张截图核对：同流混用getrandbits/randrange并由next_prime素数、n=p*q反推的randrange值、打印的32位key矩阵拼够624词后预测AES key的链条与原文最终脚本一致（3+3+5+1+612=624词）；卡片原next_prime枚举区间端点写反，已修正为[prevprime(p),p)并与原文range实现对齐；getrandbits(96/64)低32位在前拆词已由截图确认
url: /docs/crypto/prng/crypto-prng-mt19937-indirect-mixed-leak-state-recovery/
draft: false
kb_aliases:
- MT19937 间接输出
- next_prime 间隙枚举
- randrange 输出反推
- 混合泄露恢复随机状态
- 多加密函数共用随机流
- 预测 AES 密钥
---

## 一句话结论

当同一 MT19937 随机流被多个加密函数复用、且输出以“间接形态”泄露时（RSA 的 `next_prime(getrandbits(96))` 素数、`n = p·q` 反推出的 `randrange` 结果、直接打印的 32 位矩阵 key），可以把每个可恢复的 32 位块按顺序喂给 RandCrack/自写 untemper 状态恢复：`next_prime` 的素数只泄露原随机数加上一个小间隙，枚举 `[prevprime(p), p)` 即可补全；凑够对齐的 624 个状态词后，就能预测后续 `getrandbits(128)` 生成的 AES 密钥等敏感值。

## 原理

- **同一条随机流**：`random.seed(seed)` 之后，`getrandbits`、`randrange`、`randint` 都从同一个 MT19937 状态推进；不同“加密函数”只是对同一流的不同消费方式。MT 状态是 624 个 32 位词，temper 可逆，一旦恢复 624 个连续词即可预测之后所有输出。
- **间接输出的可恢复性**：
  - `p = next_prime(a)`（`a = getrandbits(96)`）：`p − a` 是素数间隙，通常很小；已知 `p` 时枚举 `a ∈ [prevprime(p), p)`（即 prevprime(p) 到 p−1，next_prime 严格大于输入）即可恢复完整 96 位值（拆成 3 个 32 位词，注意 Python `getrandbits(96)` 输出按低位在前拆词）。若间隙较大，也可用已知高位 + 少量枚举。
  - `q = randrange(lo, hi)`：若后续计算（如 `n = p·q`）把 `q` 精确暴露，则 `q` 等价于一次直接随机输出；把它换算回底层 `getrandbits` 消耗（按区间位长与拒绝采样规则），或直接把 `q` 拆词喂入。
  - 直接打印的 `getrandbits(32)` 数组：按原顺序提交即可，是最干净的观测。
- **对齐与验证**：RandCrack/自写恢复要求 624 个连续状态词、顺序正确；间接值会让“输出序号”错位，因此需要按代码执行顺序重放消费次数（如 `randrange` 内部可能因拒绝采样多消耗随机数、`next_prime` 本身不消耗随机数），并用一个已知的后续输出（下一块 key、AES 解密成功与否）验证对齐。
- **为什么能预测密钥**：AES key 由 `long_to_bytes(getrandbits(128))` 生成，位于同一流的后续位置；状态恢复后可直接向前推进并算出该 128 位值，进而解密 ECB/其它密文。ElGamal 等后续参数若也来自同一流，同样可预测。
- 根因：把 MT19937 当作安全随机源，并让多个派生值（大整数分解、打印的 key 矩阵）暴露了状态位；MT 是线性可逆 PRNG，观测足够即完全可预测。

## 触发条件

- 程序固定/未知种子初始化 Python `random`，并在多个步骤中混用 `getrandbits`、`randrange` 等生成密钥、素数或参数。
- 攻击者能获得足够多的派生值：可分解的 RSA 模数（暴露 next_prime 前的近似随机数）、`n = p·q` 等关系（暴露区间随机数）、直接打印的 32 位随机数组。
- 派生值与随机数之间的差值/间隙足够小或可枚举（素数间隙、区间边界已知）。
- 有可验证的后续输出（AES 解密结果、明文格式）用于确认状态对齐正确。

## 利用步骤

1. 按代码顺序列出所有随机消费点：每个 `getrandbits(bits)`、`randrange/randint` 调用及其位宽、是否可能因拒绝采样重复消耗。
2. 从公开输出恢复 32 位词：
   - 直接打印的数组按原样拆词；
   - `next_prime(a)` 的素数：在 `[prevprime(p), p)` 枚举候选 `a`，拆成 3 个词（可结合已知高位剪枝）；
   - `randrange` 结果：从关系式（如 `q = n // p`）解出后，按区间位长换算词。
3. 把候选词序列送入 RandCrack（`submit`）或自写 untemper + `setstate`；状态凑够 624 词后预测下一值。
4. 用后续已知值验证对齐：例如先预测下一块 32 位并与已知输出比较；或用预测出的 AES key 解密已知密文，检查明文格式（地址/域名等可读结构）。
5. 状态确认后，向前推进到目标位置，预测 AES key、ElGamal 随机数等并解密敏感数据。

## PoC

```python
from randcrack import RandCrack
from sympy import prevprime, nextprime
from Crypto.Util.number import long_to_bytes
from Crypto.Cipher import AES

def feed(rc, m, words):
    for _ in range(words):
        rc.submit(m & 0xFFFFFFFF)
        m >>= 32

# 1) next_prime 间隙枚举：p = next_prime(getrandbits(96))，拆 3 词
p1 = ...
for a in range(prevprime(p1), p1):
    rc = RandCrack()
    feed(rc, a, 3)
    # 2) 追加 randrange 结果、直接打印的 32 位 key 等
    # ...
    key = long_to_bytes(rc.predict_getrandbits(128))
    try:
        pt = AES.new(key, AES.MODE_ECB).decrypt(cipher)
        if b'_' in pt and b'.' in pt:
            print(a, key, pt)
            break
    except Exception:
        pass
```

说明：词序与消费次数必须严格按目标实现（Python `getrandbits(n)` 的低位在前、`randrange` 的拒绝采样）；`feed` 只示意拆词，实际需配合完整调用序列重放。

## 变体与关联

- 变体（素数生成）：`random_prime`/`next_prime` 的间隙更小或提供范围提示时，枚举更快；间隙大而高位已知时用高位匹配。
- 变体（输出截断）：只泄露高位/低位或经过取模时，用 Z3/GF(2) 约束恢复状态，而非直接 untemper。
- 关联：[[crypto-prng-mt19937-untemper-state-recovery-predict]]（624 个直接输出的 untemper/setstate/GF(2) 基础）；[[crypto-prng-mt19937-random-prime-gap-oracle-recovery]]（random_prime 内部消耗与异常 oracle 的复杂变体）；[[crypto-prng-mt19937-backtrack-prewindow-hidden-output]]（窗口外回溯）。
- 边界：派生关系无法唯一还原随机数（如只给 `p` 的高位且间隙巨大）、消费顺序不可重放、或程序使用 `SystemRandom`/`os.urandom` 时本链不成立。

## 检测与防御

- 防御：安全相关密钥/令牌必须使用 `secrets`/`os.urandom` 等密码学安全随机源，不能用 `random`（MT19937）。
- 防御：不要向不可信方暴露同一随机流派生的大整数关系（可分解模数、打印的随机数组）；关键随机值应在使用后立即丢弃，不与公开输出共享随机流。
- 检测（审计/CTF 侧）：代码中 `random.seed` 后混用 `getrandbits/randrange` 生成密钥与公开参数；公开输出之间能用 `next_prime`/乘法关系还原随机数；存在 624 个以上可恢复的 32 位块即提示状态可恢复。
