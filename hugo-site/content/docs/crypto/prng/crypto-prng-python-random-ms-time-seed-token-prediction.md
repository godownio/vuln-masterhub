---
id: crypto-prng-python-random-ms-time-seed-token-prediction
title: Python random 以毫秒时间戳为种子生成 token：单连接 50 次按相邻毫秒枚举种子，多连接平移窗口补偿时钟偏差
type: scenario
domain: crypto
path: crypto/prng
technique: python-random-millisecond-time-seed-token-bruteforce
tags:
- prng
- mt19937
- python-random
- time-seed
- seed-bruteforce
- token-prediction
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1046
  verified_at: '2026-12-10T16:44:22+08:00'
  notes: 已对照原文ChronoHack节核对：random.seed(int(time.time()*1000))播种、get_random按字母表choice生成20位token、50次猜测机会、exp按毫秒种子逐次递减且每轮sub=t*50平移窗口均一致；原文在低延迟webshell环境运行也一致；未复跑
url: /docs/crypto/prng/crypto-prng-python-random-ms-time-seed-token-prediction/
draft: false
kb_aliases:
- random.seed(int(time.time()*1000))
- Python 时间种子 token 预测
- 毫秒级种子枚举
- 时钟偏差窗口平移
- 猜 token 50 次
---

## 一句话结论

服务端用 `random.seed(int(time.time()*1000))` 播种后以 `random.choice` 生成短 token、且每个连接只给几十次猜测机会时，种子空间只有「毫秒时间戳」一维：攻击者在本地按同一算法从估计的服务器当前毫秒数开始逐个毫秒枚举种子生成候选 token 提交即可覆盖窗口；失败就重连并按连接次数把试探窗口在时间轴上平移（50 次/轮 ≈ 50ms/轮），补偿服务器时钟偏差与网络时延，命中后拿到 flag。

## 原理

- **种子完全决定输出**：Python `random.seed(int)` 走 MT19937 的 `init_by_array`，同一整数种子在任何进程中生成完全相同的前缀序列；`random.choice(alphabet)` 的每个取字符也可在本地精确复现。token 的生成不依赖进程内其他状态，因此「种子相同 → token 相同」。
- **种子空间只剩一维**：种子是 `int(time.time()*1000)`，即每秒 1000 个候选。50 次猜测恰好覆盖 50 个连续毫秒；只要本地时钟与服务器时钟的偏差小于约 25ms 且网络时延稳定，从本地时间附近的窗口就能命中。
- **窗口对齐与漂移补偿**：原文脚本把第一轮的第一个猜测取 `int(time.time()*1000) + 25 - sub`，之后每个猜测递减 1ms；`sub` 每换一个连接增加 50（`t*50`），等价于每一轮把 50ms 的试探窗口向过去平移一格，覆盖无法准确测量的时钟偏差（含 RTT）。多个连接累加即可覆盖较大的偏差范围。
- **低时延是前提**：窗口只有 50ms，若 RTT 抖动大于窗口宽度，猜测与服务器实际种子错位就命中不了；原文用云端 webshell 这类低延迟环境跑脚本，正是为了让本地时钟估计贴近服务器。
- **为什么成立**：随机性来源是公开可观测的时间，且没有额外秘密参与 token；每次连接重新生成 token 并不改变可预测性，只是给攻击者多次独立猜测机会。字符串精确比较也不引入旁路需求。

## 触发条件

- token 由 Python `random` 生成，种子为毫秒级（或秒级）时间戳；生成逻辑可获取（源码泄漏/推断/常见模板）。
- 每连接允许数十次猜测（原文 50 次），且允许反复建立新连接。
- 攻击者可估计服务器当前时间，网络时延足够稳定；token 长度/字符表已知。
- 仅限授权测试；线上利用需考虑速率限制与风控。

## 利用步骤

1. 复刻 token 生成器：`random.seed(seed)` 后按相同 alphabet 和长度连续 `random.choice`。
2. 以本地毫秒时间加半窗口偏移作为第一个种子估计值（如 `int(time.time()*1000)+25`）。
3. 单连接连续提交 50 个候选：种子从估计值开始逐个递减 1ms。
4. 观察响应是否出现成功提示/flag；未命中则关闭连接重建 token，并把窗口整体平移（如每轮再往过去偏移 50ms）。
5. 多轮后覆盖服务器时钟偏差区间即命中；记录命中种子可用于推算服务器时钟偏移。

## PoC

```python
import random, time
from pwn import remote

alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

def token(seed, length=20):
    random.seed(seed)
    return "".join(random.choice(alphabet) for _ in range(length))

base = int(time.time() * 1000) + 25      # 估计服务器毫秒时间（含半个窗口）
for attempt in range(20):                 # 每轮换一个连接，窗口平移 50ms
    io = remote("target", 0)
    for i in range(50):
        io.sendlineafter(b":", token(base - attempt * 50 - i))
    res = io.clean(0.5)
    if b"Congratulations" in res or b"flag{" in res:
        print(res)
        break
    io.close()
```

按原文脚本整理（种子步进与窗口平移逻辑一致），未在本机复跑；目标时间估计需按实际 RTT 调整偏移。

## 变体与关联

- 同类时间种子预测（其它语言/运行时）：[[crypto-prng-php-mt-srand-time-prefix-seed-prediction]]、[[crypto-prng-srand-time-seed-2fa-code-prediction]]、[[crypto-prng-time-seeded-rand-rc4-auth-forge]]。
- 拿到足够输出后可逆状态/种子：[[crypto-prng-mt19937-untemper-state-recovery-predict]]、[[python-random-seed-recovery]]。
- 变体：秒级种子时每秒仅 1 个候选，可直接精确猜测；种子混入 pid/uptime 等可观测低熵值时改为组合枚举；限制连接数时可考虑令牌缓存/复用或从业务侧泄露的第一段输出预测后续。
- 边界：使用 `secrets`/`os.urandom` 播种、种子含不可观测熵、服务器每次请求重新播种且时钟不可估计、或严格全局限速时，本手法不成立。

## 检测与防御

- 防御：安全 token 一律使用 `secrets`（CSPRNG）；禁止 `random.seed(time...)` 一类可预测种子用于认证/会话；对 token 设置足够长度与熵，并做失败次数限制与连接频率限制（限速不能替代随机性）。
- 检测：同一来源短时间内大量连接、每连接固定次数的高频 token 提交、失败率接近 100% 且间隔呈毫秒规律；服务端日志中出现连续递增/递减的毫秒种子猜测特征。
