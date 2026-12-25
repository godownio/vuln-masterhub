---
id: ctf-crypto-polynomial-eval-oracle-base128-coeff-extraction
title: 多项式求值 oracle 取 x=2^7 按 7 位分段直接读出 ASCII 系数，再用等值校验 oracle 还原乱序索引
type: scenario
domain: ctf
path: ctf/crypto
technique: polynomial-evaluation-oracle-base128-coefficient-extraction-permutation-oracle
tags:
- ctf
- crypto
- polynomial
- evaluation-oracle
- finite-field
- base-encoding
- permutation
- oracle
- pwntools
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1074
  verified_at: '2026-12-11T20:03:41+08:00'
  notes: 已对照原文核对（无图）：query1 以 x=128=2^7 求值，ASCII 系数<128 且 7N<=126<127 故模 2^127-1 不回绕，126 位二进制按 7 位分段即系数（原文 rjust(126) 与 [::-1] 一致）；query2 的 z=prod(not(x_i-a_i)) 等值校验仅全等时返回置换 p，再按 a[p_i]=b_i 还原；query1 每次重新随机置换/系数，跨请求插值不可行（原文插值仅假设性替代），说明准确。未验证点：未连接题目服务实跑；exp 按 N=18 处理，若 flag 更短需按段数截断（卡内已注明）。
url: /docs/ctf/crypto/ctf-crypto-polynomial-eval-oracle-base128-coeff-extraction/
draft: false
kb_aliases:
- 多项式求值 oracle 泄系数
- x=128 分系数
- Lazy Lagrange
- 等值校验 oracle 还原置换
- 多项式系数按位分段
---

## 一句话结论

当题目把 flag 字节当作 GF(M)（M=2^127−1）上多项式的系数，并提供“输入 x 返回 Σa_j·x^j mod M”的求值 oracle 时，取 x=128=2^7：ASCII 系数都小于 128，乘积结果在 128 进制下逐位无进位，二进制按 7 位一段切开就是各系数；再调用题目附属的等值校验 oracle（提交的向量恰等于乱序后的系数时返回置换 p），即可把系数还原成 flag 的原始顺序。

## 原理

- 求值 oracle 泄露的是多项式在任意点的值。正常情况下需要收集至少 deg+1 个点做插值，但如果系数取值范围远小于所选基，单点求值就能直接读出所有系数。
- 取基 b=128=2^7：`y = Σ a_j·128^j`。ASCII 字节 a_j < 128，每一“位”都在 0..127 内，不会向高位进位；只要 `y < 2^(7·N)`（本题 N≤18 时 7N=126），`y` 的 126 位二进制就是 N 个 7 位段首尾相连，每段对应一个系数。
- 等值校验 oracle：题目第二个接口在接收一串数后，计算 `z = Π_i (x_i == a_i)`（原文 `z *= not x[i] - a[i]` 在 Python 中即 `not (x[i]-a[i])`），仅当提交向量与当前乱序系数完全相等时 z=1，返回置换数组 `p_i·z`；否则返回全 0。因此把分段读出的系数原样提交，拿到置换 p 后按 `a[p_i] = 读出的系数_i` 重排即可还原 flag。
- 题目每次 query1 会重新随机置换 p 并重新生成系数数组 a，所以“分多次请求拼点做插值”在实际实现中不可行（原文的插值路线只是假设无单次输入数量限制时的替代解法）；一次求值 + 一次等值校验即可完成。
- 泛化条件：系数（明文字节）最大值 < 基 b；`b^{N} ≤ M`，保证取模不回绕；oracle 不限制 x 的取值。

## 触发条件

- 求值 oracle 接受任意（或未限制上界的）十进制 x，返回多项式值模 M；
- M 足够大（大于 b^N），flag 各字节 < b；
- 存在等值校验/比较类 oracle 可暴露系数到下标的置换；
- 单次或累计调用次数足以覆盖所需查询。

## 利用步骤

1. 向求值接口提交 x=128（2^7），得到整数 y。
2. 把 y 转二进制并补齐到 7·N 位（N 为 flag 长度），每 7 位切一段得到一个系数。
3. 按题目多项式的系数顺序反转（原文 `bytes(b)[::-1]`）得到候选 ASCII 串。
4. 把候选系数向量提交给等值校验接口；若与当前乱序数组一致则返回置换数组。
5. 用置换重排候选串：`a[perm_i] = b_i`，还原 flag。
6. 若长度未知：可先探测（N≤给定上限时按上限切段并去掉尾部零段），或结合题目给出的长度约束。

## PoC（pwntools，要点）

```python
from pwn import *
p = remote(host, port)
p.sendlineafter(b': ', b'1')
p.sendlineafter(b'> ', b'128')            # x = 2^7
y = int(p.recvline())
bits = bin(y)[2:].rjust(7*18, '0')        # 18 为 N（按题目上限）
b = bytes(int(bits[i:i+7], 2) for i in range(0, len(bits), 7))[::-1]

p.sendlineafter(b': ', b'2')
p.sendlineafter(b'> ', (' '.join(map(str, b))+' ').encode())
perm = [int(x) for x in p.recvline().split()]
a = [0]*18
for i in range(18):
    a[perm[i]] = b[i]
print(bytes(a))
```

## 变体与关联

- 基的泛化：系数最大值 < 2^k 时可用 x=2^k；若字节最大值不确定，可用更大的 x 或改用多项式插值。
- 若无等值校验 oracle，只能在已知前缀/字典约束（如 flag 格式）下枚举置换，或在一次请求中注入多个 x 收集同一多项式的点做插值。
- 插值类关联：[[ctf-crypto-berlekamp-welch-rational-function-interpolation]]（带噪声点恢复有理函数）、[[ctf-crypto-gf41-lagrange-substitution-inverse-hash-brute]]（拉格朗日插值恢复替换表）。
- 设计缺陷本质：求值 oracle 未限制输入范围 + 系数位宽与基不匹配，导致单点求值即可无损读出全部系数。

## 检测与防御

- CTF 题型记录。出题/实现视角：多项式求值类 oracle 应限制 x 的取值范围（如只允许小整数）或加入随机化掩码，避免“基 = 2^k”时系数可直接分段；对同一多项式的求值次数与输入位数做限制；等值校验接口不应据此暴露完整置换。
- 解题视角：先判断系数上界与模数大小关系，优先尝试单点基编码；不可行再走插值或格/枚举路线。
