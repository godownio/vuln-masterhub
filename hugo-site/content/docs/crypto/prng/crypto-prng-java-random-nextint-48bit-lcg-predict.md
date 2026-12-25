---
id: crypto-prng-java-random-nextint-48bit-lcg-predict
title: java.util.Random nextInt 预测：48 位 LCG 仅输出高 32 位，由前两个有符号 int 枚举低 16 位种子（补码还原负数）预测第三个
type: scenario
domain: crypto
path: crypto/prng
technique: java-util-random-nextint-48bit-lcg-state-recovery
tags:
- crypto
- prng
- java
- lcg
- truncated-output
- state-recovery
- brute-force
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1314
  verified_at: '2026-12-15T23:46:27+08:00'
  notes: 已对照原文全文与6张图片核对：JDK Random.nextInt→next(32)、next(bits)源码、常量 0x5DEECE66D/0xB/(1L<<48)-1、LCG公式及两组控制台输出样例（1564370740/2121441037/1575772409 与 1135971603/1130772191/-2133786434）均与卡片一致；卡片 PoC 已在本地运行，两组样例预测输出与原文控制台一致。dedup 其余候选仅 related（LCG 高16位枚举、MT19937 等不同参数/API），非重复；无CTF名，domain与path一致，无sources，无affected_versions/CVE。已 verify。
url: /docs/crypto/prng/crypto-prng-java-random-nextint-48bit-lcg-predict/
draft: false
kb_aliases:
- java.util.Random 预测
- Java Random nextInt 预测
- Java 随机数种子恢复
- next(32) 高 32 位截断
- 0x5DEECE66D 种子枚举
- Java Random 补码负数处理
---

## 一句话结论

`java.util.Random.nextInt()` 调用 `next(32)`：内部以 48 位 LCG `nextseed = (oldseed * 0x5DEECE66DL + 0xBL) & ((1L<<48)-1)` 推进种子，返回 `(int)(nextseed >>> 16)`，即只泄露新种子的高 32 位、丢掉低 16 位。因此拿到连续两个 `nextInt()` 输出 x1、x2 后，把 x1 当作 48 位种子的高 32 位（低 16 位仅 2^16 种可能）逐一枚举，对每个候选推进一步并验证 `((a*seed+b)&mask) >>> 16 == x2` 就能唯一还原 seed1，再推进两步算出第三个输出；输出为负时先按 Java int 补码（`-x` 即 `(~x)+1`）还原成无符号 32 位再套同一逻辑，正负数均可准确预测。

## 原理

- **源码实现**：JDK 中 `nextInt()` 直接 `return next(32);`；`next(int bits)` 的 do-while 为 `oldseed = seed.get(); nextseed = (oldseed * multiplier + addend) & mask;`（`compareAndSet` 仅做原子更新，通常一次成功），最后 `return (int)(nextseed >>> (48 - bits));`。类常量：`multiplier = 0x5DEECE66DL`、`addend = 0xBL`、`mask = (1L << 48) - 1`。`new Random()` 无参构造以当前系统时间等生成初始种子。
- **LCG 本质**：种子更新 `X_{n+1} = (a·X_n + c) mod 2^48`，与 Linear Congruential Generator 公式一致（`& mask` 等价于模 2^48，只保留 48 位）。`next(32)` 时 `48 - 32 = 16`，返回的是 `nextseed >>> 16`——**高 32 位截断输出**，每次调用丢弃低 16 位。
- **状态恢复**：设第一个输出来自种子 seed1，则 `x1 = seed1 >>> 16`，反推 `seed1 = (x1 << 16) | low16`，low16 只有 2^16 个候选；对每个候选计算 `seed2 = (a·seed1 + b) & mask`，检查 `seed2 >>> 16 == x2`，命中即确定 seed1。随后 `seed3 = (a·seed2 + b) & mask`，第三个输出 `x3 = seed3 >>> 16`。
- **补码与 >>> 符号问题**：`>>>` 是无符号右移（高位补 0），但 `(int)` 强转按 32 位有符号 int 解释——若右移结果最高位为 1 就是负数（`nextInt()` 输出可为负）。观察值是负数时需先转成对应的无符号 32 位：`n2p(x) = ((-x) ^ 0xFFFFFFFF) + 1`（即对补码再取补码）；预测出的 `x3_unsigned` 若最高位为 1，则真值为 `-(((x3_unsigned) ^ 0xFFFFFFFF) + 1)`（等价于 `x3_unsigned - 2^32`）。处理符号后正负样本都能命中，如 x1=1135971603、x2=1130772191 预测出 -2133786434，x1=1564370740、x2=2121441037 预测出 1575772409。
- **为什么成立**：48 位状态只输出高 32 位，留 16 位未知，枚举空间仅 65536 且可用第二个输出即时验证；全部常量为公开固定值，无需任何密钥。

## 触发条件

- 目标代码使用 `java.util.Random`（常见 `Random random = new Random(); random.nextInt()`），而非 `SecureRandom`，且用于与安全相关的值（token、验证码、抽奖、密码/重置码、题目挑战等）。
- 攻击者能观察到至少两个连续完整 32 位输出（`nextInt()` 原值，含正负号）；原题即程序依次打印三个 `nextInt()`，给出前两个要求预测第三个。
- 各输出来自同一 `Random` 实例的相邻 `next(32)` 调用（无中间其他 `next` 消耗、无多线程交错）。
- 有离线计算能力枚举 2^16 个候选（瞬时完成）。

## 利用步骤

1. 反编译（如 jd-gui 看 Main.class）确认使用 `new Random()` + `nextInt()`，不是 `SecureRandom`。
2. 记录连续两个输出 x1、x2；若为负按补码还原为无符号 32 位。
3. 枚举 low16：`seed = (x1u << 16) + i`，`i in 0..2^16-1`，检查 `((a*seed + b) & mask) >> 16 == x2u`，得到唯一 seed1。
4. `seed2 = (a*seed1 + b) & mask`、`seed3 = (a*seed2 + b) & mask`，`x3u = seed3 >> 16`；按最高位是否有符号位转回 Java int（`x3u >= 2^31` 时减 2^32）即第三个输出。
5. 原文用于预测题目第三个随机数；同类实战可扩展到预测同一 `Random` 实例后续生成的 token/验证码等（需连续观测）。

## PoC

含负数处理的完整 exp（原文，Python 2 写法整理为 Python 3）：

```python
a = 0x5DEECE66D
b = 0xB
mask = (1 << 48) - 1

def n2p(x):  # Java 负 int -> 无符号 32 位（对补码再取补码）
    if x < 0:
        y = -x
        y ^= (1 << 32) - 1
        return y + 1
    return x

def findseed(x1, x2):
    x1 = n2p(x1)
    x2 = n2p(x2)
    seed = x1 << 16
    for _ in range(2 ** 16):
        if ((a * seed + b) & mask) >> 16 == x2:
            return seed
        seed += 1

def cal_x(seed):  # 高 32 位 -> Java 有符号 int
    x = seed >> 16
    if x & 0x80000000:          # 最高位为 1，是负数
        return -(((x ^ 0xFFFFFFFF) + 1))
    return x

x1, x2 = 1564370740, 2121441037      # 全正样例
seed1 = findseed(x1, x2)
seed2 = (a * seed1 + b) & mask
seed3 = (a * seed2 + b) & mask
print(cal_x(seed3))                  # 1575772409

x1, x2 = 1135971603, 1130772191      # 第三个为负样例
seed1 = findseed(x1, x2)
seed2 = (a * seed1 + b) & mask
seed3 = (a * seed2 + b) & mask
print(cal_x(seed3))                  # -2133786434
```

## 变体与关联

- **通用截断 LCG 恢复**：[[crypto-prng-lcg-high16-state-recovery-enumeration]]（32 位状态 LCG 高 16 位输出枚举低 16 位，原理同型但参数/API 不同，本卡为 JDK `java.util.Random` 专用常量 48 位状态与有符号 int 补码处理）。
- **相关**：[[crypto-prng-lcg-parameter-recovery-delta-gcd]]（未知参数时先恢复 a/c/m）；[[crypto-prng-mt19937-untemper-state-recovery-predict]]（另一类常见 PRNG）；[[crypto-prng-python-random-small-int-seed-bruteforce]]（其他语言弱随机预测）。
- **变体**：`next(bits)` 通用泛化时泄露 `nextseed >>> (48-bits)` 的高 bits 位，枚举空间为 2^(48-bits)（bits 越小枚举越大）；`nextInt(bound)` 还有取模/拒绝采样，`nextLong()` 由两次 `next(32)` 拼成 64 位，`nextDouble()` 组合 `next(26)`、`next(27)`（原文未展开，使用时按实际采样方式建模）。
- **边界**：需要同一实例、无中间消耗、按顺序的完整输出；多线程并发 CAS、间插 `new Random()`、或观察值与调用顺序错位会使模型失效，此时需要更多连续输出建立约束。

## 检测与防御

- **防御**：安全相关随机数改用 `java.security.SecureRandom`（或 `SecureRandom.getInstanceStrong()`），禁止用 `java.util.Random`/`Math.random()` 生成 token、验证码、口令重置码、会话 ID 等；不要向外部连续暴露同一 `Random` 实例的多次输出（如“打印三个随机数”）；需要种子时不要依赖可推测的时间种子。
- **检测/审计**：代码中搜索 `new Random()`、`java.util.Random` 是否出现在认证/抽奖/令牌逻辑；接口是否连续返回多个随机数或可枚举的“挑战值”；发现连续 `nextInt()` 输出即可离线 2^16 枚举复现。
- **分析侧**：拿到两个连续 32 位输出时直接枚举 low16 并校验；遇负数先补码还原。
