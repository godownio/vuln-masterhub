---
id: ctf-crypto-multi-layer-aes-mitm-known-plaintext
title: 多层 AES 串联且密钥空间小：已知明密文前后各半枚举取中间态交集的中间相遇攻击
type: scenario
domain: ctf
path: ctf/crypto
technique: multi-layer-aes-mitm-known-plaintext
tags:
- ctf
- crypto
- aes
- mitm
- known-plaintext
- weak-key-derivation
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1143
  verified_at: '2026-12-13T09:59:33+08:00'
  notes: 已对照原文 mitm 题核对；4 层 AES 密钥派生与前后两两分割取中间态交集流程一致，最终密钥为四密钥拼接哈希；玩具 PoC 小参数跑通，原题未复跑
url: /docs/ctf/crypto/ctf-crypto-multi-layer-aes-mitm-known-plaintext/
draft: false
kb_aliases:
- 4 层 AES 中间相遇
- meet-in-the-middle AES
- 双层加密 MITM
- 中间密文交集
- 空间换时间破多层加密
---

## 一句话结论

当同一明文被 `r≥2` 层 AES（ECB）用彼此独立的密钥依次加密、且每层密钥都从很小的候选空间（如 3 字节取自 14 字符表后哈希）派生时，已知一组明密文对即可做中间相遇：从前枚举前一半层的所有密钥组合算出中间态集，从后枚举后一半层逆推中间态集，两集合的交集给出真实中间态与密钥链，再按题目方式派生最终密钥解密目标密文。

## 原理

- **级联不增加有效强度**：`E = E_kr∘…∘E_k1`，若每层密钥空间只有 `N` 个候选，穷举全部 `N^r` 组合不可行；中间相遇把复杂度降到约 `2·N^(r/2)` 次加解密（空间换时间）。
- **4 层取 2+2**：前向集合 `{E_k2(E_k1(leak))}`，后向集合 `{D_k3(D_k4(cipher))}`；真实 `(k1..k4)` 对应的中间态必然同时属于两集合。**注意解密顺序必须是先剥最外层 `k4` 再 `k3`**，写反会得到错误中间态。
- **交集可能不唯一**：若多条密钥链命中，用第二组已知明密文对、或最终密文能解出合法明文（如 `unpad` 成功、明文格式可读）来过滤。
- **为什么成立**：AES 是双射，给定中间态可唯一确定两端；密钥派生空间小才是根因，层数只影响枚举分割点。本题最终 flag 密钥为 `sha256(k1‖k2‖k3‖k4)`，因此必须恢复全部四层密钥后才能解密。

## 触发条件

- 多层分组加密串联（AES-ECB，或固定 IV 的 CBC 可逐块等效处理），层数 ≥2。
- 每层密钥从小的有限集合派生（短口令、小字符集排列、时间种子、截断哈希等），可枚举。
- 至少一组已知明文-密文对（固定提示串、已知文件头等）作为中间相遇支点。
- 各层相互独立、加解密方向已知。

## 利用步骤

1. 确认分层与密钥派生方式，枚举每层候选密钥集合（如 14^3 个 3 字节串各取 sha256）。
2. 选分割点：4 层取 2+2，3 层取 1+2；前向枚举前一半层加密已知明文，建立「中间态 → 密钥组合」映射。
3. 从密文按逆序逐层解密后一半层，每得到一个中间态就在前向映射中查找。
4. 命中后按题目方式用全部密钥派生最终密钥（如 `sha256(拼接)`），解密目标密文。
5. 交集多解时用第二组明密文对或明文格式（`unpad`、可打印字符）过滤。

## PoC

玩具示例（本机已用小字母表跑通，恢复出 `flag{mitm_toy}`）：

```python
from itertools import product
from hashlib import sha256
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# 每层密钥从 2 字节 × 3 字符表派生；实际题目换成 3 字节 × 14 字符表即可
cands = [sha256(bytes(p)).digest() for p in product(b"abc", repeat=2)]

fwd = {}
for k1 in cands:
    c1 = AES.new(k1, AES.MODE_ECB).encrypt(known_pt)
    for k2 in cands:
        fwd[AES.new(k2, AES.MODE_ECB).encrypt(c1)] = (k1, k2)

for k3 in cands:
    for k4 in cands:
        # 逆序剥两层：先 D_k4 再 D_k3
        mid = AES.new(k3, AES.MODE_ECB).decrypt(
              AES.new(k4, AES.MODE_ECB).decrypt(known_ct))
        if mid in fwd:
            ks = fwd[mid] + (k3, k4)
            enc_key = sha256(b"".join(ks)).digest()
            pt = unpad(AES.new(enc_key, AES.MODE_ECB).decrypt(flag_ct), 16)
            print(pt)
```

说明：按最小结构复现攻击思路；原题候选集更大但流程相同，未对原题复跑。

## 变体与关联

- 变体：3 层取 1+2 或 2+1，分割点按「两侧枚举量尽量均衡」选择；层数更多时同理。
- 变体：CBC 固定 IV 时逐块按 ECB 处理；CTR/OFB 等流模式级联可化为密钥流异或，MITM 形式不同。
- 区分：[[ctf-crypto-rsa-small-key-meet-in-middle-split-powers]] 是 RSA 幂运算的小空间明文拆段查表；本卡是分组密码多层级联的中间态交集。
- 关联：[[crypto-aes-short-password-sha256-triple-cbc-bruteforce]]（三层 AES 直接穷举短口令）、[[ctf-crypto-subset-sum-mitm-half-split]]（折半思想）。
- 边界：候选空间稍大（如 6 字节以上）时时间/内存不可行；密钥间若相关可直接利用相关性而无需通用 MITM。

## 检测与防御

- 不要用「同一分组密码级联多层 + 短密钥」冒充增强安全；密钥派生空间必须足够大，层数不能弥补弱密钥。
- 避免向攻击者提供已知明文的加密结果（加密 oracle 会给中间相遇提供支点）；协议输出加随机化并认证。
