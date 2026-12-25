---
id: crypto-prng-python-random-small-int-seed-bruteforce
title: Python random 小整数种子空间爆破：按首个 randint 输出枚举种子预测下一输出
type: scenario
domain: crypto
path: crypto/prng
technique: python-random-small-int-seed-bruteforce
tags:
- prng
- mt19937
- python-random
- seed-bruteforce
- output-prediction
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1138
  verified_at: '2026-12-13T08:53:20+08:00'
  notes: 已对照原文核对种子区间首个randint指纹逻辑与示例种子一致
url: /docs/crypto/prng/crypto-prng-python-random-small-int-seed-bruteforce/
draft: false
kb_aliases:
- random.seed 爆破
- Python 随机数种子枚举
- randint 首输出匹配
- 猜数字预测
- MT19937 小种子
---

## 一句话结论

当 Python 服务端用 `random.seed(n)` 且 n 来自较小的整数区间（如 7 位随机数），并对外暴露第一次 `random.randint` 的结果时，可在本地枚举该区间内所有种子，用“第一个 randint 输出等于已知值”定位种子，再重新播种、消耗掉第一次抽取，即可精确预测后续输出。

## 原理

- Python `random` 是 MT19937；`seed(int)` 之后的输出序列完全由种子决定，跨进程、跨机器可精确复现。
- `random.randint(a, b)` 由 `_randbelow(b-a+1)` 实现（getrandbits + 拒绝采样），同样的种子与参数在任何环境给出同样的值。
- 攻击者拿到第一次抽取结果后，对候选种子逐个播种并抽一次 `randint`，相等即命中；候选区间大小为 N 时成本约为 N 次“播种 + 抽取”。
- 命中后重新播种，连续抽两次：第一次丢弃（对应已公开的值），第二次就是要预测的值；抽取次数必须与业务完全一致。
- 为什么可行：种子空间远小于输出空间，且攻击者观测到一个精确输出可作为筛选条件；每个种子生成的第一个输出相当于种子指纹，误命中概率约为 1/输出空间。

## 触发条件

- 服务端用 Python `random`（而非 `secrets` / `os.urandom`）生成需要保密或参与校验的数值。
- 种子为小范围整数（示例区间 1000000–9999999），或能通过其它信息把候选区间大幅收窄。
- 攻击者能获得至少一个相同种子下的输出（如服务端先展示第一个随机数、再要求猜第二个）。
- 生成参数（`randint` 上下界、抽取次序）已知或可从源码/响应推断。

## 利用步骤

1. 确认抽取逻辑：`random.seed(seed)`、`randint` 上下界、第几次抽取是目标。
2. 记录已知的第一个输出值。
3. 枚举候选种子：本地播种并抽取第一个数，与已知值比较，命中即得种子。
4. 用命中种子重建序列，抽取与业务相同次数（消耗掉已公开的输出），取后续输出提交。
5. 若区间内出现多个命中（概率极低），用第二个观测值消歧。

## PoC

```python
import random

known_first = 1511211024            # 服务端已公开的第一次 randint 结果
seed_found = None
for i in range(1_000_000, 10_000_000):
    random.seed(i)
    if random.randint(1_000_000_000, 9_999_999_999) == known_first:
        seed_found = i
        break
print("seed =", seed_found)         # 示例命中 5755283

random.seed(seed_found)
random.randint(1_000_000_000, 9_999_999_999)          # 消耗第一次（已知）
print(random.randint(1_000_000_000, 9_999_999_999))   # 预测下一次
```

区间约 900 万个种子，普通单机数十秒到数分钟可枚举完。

## 变体与关联

- 时间种子：种子为 `int(time.time())` 或毫秒时间戳时改为枚举时间窗口，见 [[crypto-prng-python-random-ms-time-seed-token-prediction]]。
- 多个连续输出：可直接恢复 MT19937 内部状态而无需种子，见 [[crypto-prng-mt19937-untemper-state-recovery-predict]]。
- 拥有完整状态：可逆推种子低 32 位，见 [[python-random-seed-recovery]]。
- 其他运行时：glibc `rand()` 的小种子爆破见 [[crypto-prng-glibc-rand-small-seed-bruteforce]]。
- 边界：种子空间达 2^32 级或输出区间远大于种子空间时枚举成本不可接受；服务端混入不可观测熵（pid、urandom）则不可行。

## 检测与防御

- 防御：安全敏感值使用 `secrets` / `secrets.randbelow`；不要用 `random` 生成口令、验证码、令牌或判题种子；不要把第一次输出提前暴露给客户端。
- 检测：同一来源短时间内大量提交、失败提交呈模式化间隔；日志中同一 IP 高频猜测。
- 加固：限制猜测次数与连接频率；每次会话使用独立的高熵种子。
