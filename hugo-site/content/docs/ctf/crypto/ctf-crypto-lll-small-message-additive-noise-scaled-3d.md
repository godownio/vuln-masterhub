---
id: ctf-crypto-lll-small-message-additive-noise-scaled-3d
title: b≡a·m+c (mod p) 双小未知量：首列缩放 3D 格 LLL 同时恢复短消息 m 与小加性项 c
type: scenario
domain: ctf
path: ctf/crypto
technique: lll-small-message-additive-noise-scaled-3d
tags:
- ctf
- crypto
- lattice
- lll
- modular
- small-unknowns
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1078
  verified_at: '2026-12-11T23:00:55+08:00'
  notes: 已对照原文核对：b=am+c-kp展开、(1,m,k)左乘[[K,0,b],[0,1,-a],[0,0,p]]得(K,m,c)推导正确；K=2^377、m 327bit、c 400bit、p/a 1024bit与原文示例一致；行列式Kp与Hermite界2^467的量级推演成立
url: /docs/ctf/crypto/ctf-crypto-lll-small-message-additive-noise-scaled-3d/
draft: false
kb_aliases:
- b=(a*m+c)%p 格攻击
- 小消息小噪声 3D 格
- 缩放嵌入恢复短消息
- scaled embedding small unknown
---

## 一句话结论

已知 `b = (a·m + c) mod p` 与 `a`、`p`（约 1024 bit），其中消息 `m`（如 327 bit）与加性项 `c`（如 400 bit）都远小于 `p` 时，构造 3×3 格 `[[K,0,b],[0,1,-a],[0,0,p]]`（`K` 取与 `m`、`c` 位长同量级，如 `2^377`），LLL 会约出短向量 `(K, m, c)`，第二分量即消息、第三分量为加性项。

## 原理

- 展开取模：`b = a·m + c - k·p`（k 为整数），移项得 `b - a·m + k·p = c`。
- 取整数系数向量 `(1, m, k)` 左乘格基行：
  `(1, m, k)·[[K,0,b],[0,1,-a],[0,0,p]] = (K, m, b - a·m + k·p) = (K, m, c)`。
  目标向量的三个分量分别只有 K、`m`、`c` 大小，远短于格中普通向量。
- 为什么必须加 `K` 缩放：若 `K=1`，目标向量 `(1, m, c)` 的长度被 `c`（400 bit）主导，而该 3 维格行列式只有 `p`（1024 bit），Hermite 界约 `p^{1/3} ≈ 2^341 < 2^400`，LLL 找不到；首列乘 `K=2^377` 后行列式变为 `K·p ≈ 2^1401`，Hermite 界升到约 `2^467`，短向量重新落入可约出范围。
- `K` 的取法：让三个坐标的量级接近（本例 `m` 327 bit、`c` 400 bit，取 `K=2^377` 居中）。理论上需 `max(m, c, K) ≲ (K·p)^{1/3}`，即 `K` 不超过约 `sqrt(p)`，否则第一分量自身又变长。
- 读数：约减结果中第一分量为 `±K` 的行，第二分量为 `±m`，第三分量为 `±c`；取绝对值 `long_to_bytes`。若 `m` 只是后续解密用的密钥，则继续走题目给出的解密流程。

## 触发条件

- 公开关系 `b = (a·m + c) mod p` 及 `a`、`p`；
- `m`、`c` 的位长上界已知，且都显著小于 `p`（典型：短消息 + 小随机加性项/噪声）；
- `m` 与 `c` 位长可被一个居中缩放的 `K` 配平；
- 有 SageMath 的 `LLL`。

## 利用步骤

1. 从生成脚本/题面估计 `m`、`c` 的位长。
2. 取 `K` 约为两者位长的居中值（也可在 `2^bits_m` 到 `2^bits_c` 之间多试几个）。
3. 构造 `matrix(ZZ, [[K,0,b],[0,1,-a],[0,0,p]])` 并 LLL。
4. 遍历约减行，找第一维绝对值等于 `K` 的向量；第二维绝对值即 `m`，第三维即 `c`。
5. 用恢复的 `m` 执行后续步骤（异或、AES 解密等），并用 `b == (a*m + c) % p` 校验。

## PoC

```python
# sage
from sage.all import *
from Crypto.Util.number import getPrime, long_to_bytes
import random

p = getPrime(1024)
a = getPrime(1024)
m = random.getrandbits(327) | (1 << 326)   # 短消息（327 bit）
c = getPrime(400)                          # 小加性噪声（400 bit）
b = (a * m + c) % p

K = 2**377
for row in matrix(ZZ, [[K, 0, b], [0, 1, -a], [0, 0, p]]).LLL():
    if abs(row[0]) == K:
        rec_m, rec_c = abs(row[1]), abs(row[2])
        assert rec_m == m and rec_c == c
        print(long_to_bytes(rec_m))
        break
```

## 变体与关联

- 变体：`m` 具体位长未知只有上界时，在合理区间枚举 `K` 多建几组格，按"第一维恰为 `K`"筛行。
- 变体：没有加性项（`b = a·m mod p`）时退化为二维线性同余，见 [[ctf-crypto-lll-linear-congruence-two-small-unknowns-2d]]。
- 差异：多组 `t_i·key + z_i ≡ g_i (mod p)` 的小噪声 HNP 用"误差行 + K 缩放"的 `(n+2)` 维构造、恢复长 key，见 [[ctf-crypto-hnp-small-additive-error-lll-key-recovery]]；本卡是单组双小未知量的 3D 缩放嵌入，`K` 用于放大行列式而不是对齐误差。
- 关联：同属"缩放配平让两个量级不同的分量成为短向量"的技巧，见 [[ctf-crypto-lll-modular-inverse-small-multiplier]]。
- 边界：`m` 或 `c` 与 `p` 同量级时目标向量不再显著短，需更多样本/方程或换攻击面。

## 检测与防御

- 检测（CTF 视角）：看到 `b = (a·m + c) % p` 且能推断 `m`、`c` 都是小子界（短消息 + 小噪声），直接试 3D 缩放格，不要枚举。
- 防御：短消息不要以"大系数相乘 + 小噪声"的方式模大素数隐藏；应使用标准加密或加盐哈希，保证秘密与噪声的联合空间足够大，使短向量嵌入不可行。
