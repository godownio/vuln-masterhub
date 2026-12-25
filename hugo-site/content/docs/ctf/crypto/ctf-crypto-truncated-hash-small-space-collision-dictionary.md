---
id: ctf-crypto-truncated-hash-small-space-collision-dictionary
title: 截断哈希碰撞：输入空间仅 26^3 时全量预计算 Floyd 判圈的 m0→m1 碰撞对字典，按服务端 m0 反查提交
type: scenario
domain: ctf
path: ctf/crypto
technique: truncated-hash-small-space-collision-dictionary
tags:
- ctf
- crypto
- hash
- collision
- floyd
- cycle-detection
- truncated-hash
- dictionary
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1261
  verified_at: '2026-12-14T17:11:48+08:00'
  notes: 已对照原文源码与图06核对：截断 SHA-512 末 3 字节、26^3 全量预计算 Floyd 碰撞对建 m0→m1 字典、pwn 反查提交流程一致；PoC 已修正 code 入环分支（原文 floyd 会换随机 code 递归重算），修正后本地验证 NLZ/SVJ 等入环样例均返回 m0!=m1 且哈希相等的有效碰撞对。未验证点：未跑完整 17576 全量预计算。frontmatter 无 sources/source_url。
url: /docs/ctf/crypto/ctf-crypto-truncated-hash-small-space-collision-dictionary/
draft: false
kb_aliases:
- Floyd 判圈找碰撞
- 截断 SHA-512 碰撞
- 小输入空间预计算字典
- m0 m1 碰撞对
- 哈希尾部截断 k 字节碰撞
---

## 一句话结论

当题目用 `sha512(message).digest()[-k:]` 做截断哈希、随机 code 只有 3 个大写字母（26^3=17576 种）、并要求攻击者给出与服务器所发 `m0` 不同但截断哈希相同的 `m1` 时，直接对全部 17576 个 code 运行题目的 Floyd 判圈函数得到各自 `(m0, m1)` 碰撞对，建立 `m0→m1` 字典；服务器发来的 `m0` 必在字典中，反查提交对应 `m1` 即通过。

## 原理

- **截断哈希输出空间小**：SHA-512 只取最后 k=3 字节，输出空间仅 2^24；输入空间又被限制为 26^3 个三字母串，碰撞概率极高，题目本质上是在“小定义域 + 小值域”的函数图上找碰撞。
- **Floyd 判圈给出碰撞对**：把 `h(x)=sha512(x)[-3:]` 看成函数图，从 code 出发迭代必然进入环；Floyd 算法先让龟兔相遇找到环，再从头同步前进定位环入口，环入口的两个不同前驱 `m0`、`m1` 满足 `h(m0)==h(m1)` 且 `m0!=m1`——正是题目要求的关系。
- **服务端 m0 来自同一小空间**：服务器随机 code 是 3 个大写字母，`floyd(code)` 返回的 m0 必然是这 17576 个 code 之一经同一算法得到的结果；因此离线对全空间预计算后，服务端 m0 一定能在字典里查到 m1。
- **为什么不用通用碰撞搜索**：生日攻击找 24 位截断碰撞约需 2^12 次哈希，可行，但预计算更直接：17576 次 Floyd 运行即可覆盖题目的全部可能输出，且每个 code 天然给出成对结果。
- **失败分支**：若 code 本身已在环上（pre_period_length 为 0），题目的 floyd 会提示并递归换随机 code 重算；预计算脚本照常运行，记录最终返回的碰撞对即可。

## 触发条件

- 题目服务端对随机 code 计算并公开 m0，要求提交 m1，校验 `m0 != m1 and h(m0) == h(m1)`。
- 哈希为固定截断（如 SHA-512 取末 3 字节），随机 code 的生成空间足够小（如 26^3）且可由源码确定。
- 攻击者能离线运行与题目相同的哈希与判圈逻辑。

## 利用步骤

1. 从题目源码确认 code 生成规则（3 个大写字母）、截断方式（`digest()[-3:]`）与判圈函数。
2. 枚举全部 26^3 个 code，逐个运行题目的 `floyd(code)`，收集返回的 `(m0, m1)`，写成 `m0(hex) -> m1(hex)` 字典。
3. 连接服务端，读取 “Your m0 is:<hex>”，在字典中反查对应 m1。
4. 将 m1（hex）发送给服务端，服务端校验通过后输出 flag。
5. 若字典查不到（例如服务端 code 含小写或长度变化），退回生日攻击：随机取输入对，找 24 位截断哈希碰撞。

## PoC

```python
import hashlib
def h(x, k=3):
    return hashlib.sha512(x).digest()[-k:]

def floyd(code, k=3):
    turtle, hare = h(code, k), h(h(code, k), k)
    while turtle != hare:
        turtle = h(turtle, k); hare = h(h(hare, k), k)
    turtle = code
    m0, pre_period_length = None, 0
    while turtle != hare:
        m0 = turtle
        turtle = h(turtle, k); hare = h(hare, k)
        pre_period_length += 1
    if pre_period_length == 0:   # code 本身在环上：与题目一致，换随机 code 重算
        import random
        return floyd("".join(random.choice(table) for _ in range(3)), k)
    m1 = None
    hare = h(turtle, k)
    while turtle != hare:
        m1 = hare; hare = h(hare, k)
    return m0, m1

table = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
d = {}
for a in table:
    for b in table:
        for c in table:
            m0, m1 = floyd(a + b + c)
            d[m0.encode("hex")] = m1.encode("hex")   # Python2；Py3 用 m0.hex()
# 连服务端读 m0，提交 d[m0]
```

```python
from pwn import *
sh = remote("<host>", <port>)
sh.recvuntil("is:")
m0 = sh.recvline().strip()
sh.recvuntil("m1:")
sh.sendline(d[m0])
sh.interactive()
```

## 变体与关联

- 截断长度更短（k=2）时碰撞更密集，直接随机对撞即可；k 较大时仍可用全空间预计算或生日攻击。
- 若题目限制 m1 与 m0 同为 3 字节但 code 空间不同，需按实际生成规则枚举。
- 相关：小空间黑盒建表类题目（选择输入→输出映射）与本卡思路一致，都是“枚举定义域、建立可反查映射”。

## 检测与防御

- 出题/实现侧：不要用截断过短的哈希做不可区分校验；校验 m1 时应确保 m0/m1 来自服务端不可预测的输入，并加时间限制与次数限制。
- 增大输入空间或改用完整哈希/带密钥 MAC，可消除离线预计算与碰撞空间。
- 监控短时间内的全空间枚举特征（大量连接/请求、固定模式输入）。
