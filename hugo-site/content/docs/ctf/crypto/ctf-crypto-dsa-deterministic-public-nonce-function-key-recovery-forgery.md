---
id: ctf-crypto-dsa-deterministic-public-nonce-function-key-recovery-forgery
title: DSA 签名 nonce 由公开确定性函数从消息与 q 复算（k=nonce(msg,q)）：用一次公开签名的 (r,s) 与 k 反解私钥 x=(s·k−h)·r⁻¹ mod q 并伪造任意消息签名
type: scenario
domain: ctf
path: ctf/crypto
technique: dsa-deterministic-computable-nonce-key-recovery-forgery
tags:
- ctf
- crypto
- dsa
- nonce
- predictable-nonce
- signature-forgery
- private-key-recovery
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1391
  verified_at: '2026-12-19T18:52:02+08:00'
  notes: 已对照原文核对：sign() 中 k=nonce(data,q)，nonce(msg,num) 只依赖 s2h(msg) 逐位 i**i 与 3141592653 取末 6 位及公开 q；原文从 pub 提取 p,q,g，对 admins 取 (r1,s1) 后 priv=(((s1*k)%q-h)%q)*modinv(r1,q)%q，断言重签 r1==r、s1==s 后再 sign('admin')，卡内步骤与公式一致；原文脚本未在本机执行。dedup 候选（lcg/known-nonce 等 DSA 卡需两次签名或未知参数，ecdsa-public-seed 为 ECDSA 算法不同）均 related，非重复。
url: /docs/ctf/crypto/ctf-crypto-dsa-deterministic-public-nonce-function-key-recovery-forgery/
draft: false
kb_aliases:
- DSA 可预测 nonce
- DSA 确定性 nonce 私钥还原
- DSA 私钥公式
- nonce(msg, q)
- DSA 签名伪造
---

## 一句话结论

DSA 服务端签名代码里的随机数 k 不是真随机，而是由公开函数 `k = nonce(msg, q)` 从消息与公开参数 q 确定性算出的（`s` 仅由 `k、h、r、priv` 运算生成）；攻击者只要让服务端对任一已知字符串签名拿到 `(r, s)`，再本地复算同一个 k，就能直接解方程 `x = ((s·k − h) mod q) · r⁻¹ mod q` 得到私钥，进而伪造任意消息（如管理员名）的合法签名通过验签。

## 原理

- **DSA 签名方程**：`r = (g^k mod p) mod q`，`s = k⁻¹·(h + r·x) mod q`（x 为私钥，h 为消息摘要）。若 k 已知（或可复算），把它代入第二式即得 `x = (s·k − h)·r⁻¹ mod q`。
- **非随机 nonce 来源**：原文 `sign(data)` 中 `k = nonce(data, q)`，而 `nonce(msg, num)` 只依赖消息（`s2h` 后的十六进制串逐位 `i**i` 再与 `3141592653` 运算取末 6 位）和公开的 `q`，不含任何服务端秘密。因此同一消息的 k 对所有人可算。
- **公钥参数可提取**：从 `pub`（DSA 公钥文件）提取 `p, q, g`；攻击者只需一次对已知字符串（原文为 `admins`）的签名请求获得 `(r1, s1)`，与本地 `nonce`、`sha512` 摘要一起完成还原。
- **验算**：原文用还原出的 priv 重新 `sign("admins")`，断言 `r1==r`、`s1==s` 均成立，再 `sign("admin")` 生成伪造签名。
- **本质**：DSA 安全性要求 k 保密且不可预测（k 泄露等价于私钥泄露）。这里既不是 nonce 复用也不是偏置，而是 k 由公开函数确定性派生，等价于直接公开 k。

## 触发条件

- 服务端使用 DSA 签名且签名接口可对攻击者指定的已知消息签名（返回 r、s）。
- k 的生成是公开可复算的确定性函数（本例：`k = nonce(s2h(msg), q)`），或存在任何 k 可预测来源。
- DSA 公共参数 `p, q, g` 可从公钥/接口获得。
- 服务端验签仍用同一套参数（攻击者伪造的签名能被验证通过）。

## 利用步骤

1. 从 `pub` 读取 DSA 公钥并解析 `p, q, g`。
2. 审计签名源码，确认 `k = nonce(data, q)` 只依赖公开输入，可本地复刻。
3. 让服务端对一个已知字符串（原文 `admins`）签名，拿到 `(r1, s1)`。
4. 本地计算 `data = s2h("admins")`、`k = nonce(data, q)`、`h = int(sha512(data).hexdigest(), 16)`。
5. 求私钥 `priv = (((s1*k) % q - h) % q) * modinv(r1, q) % q`。
6. 用 priv 对目标消息（原文 `admin`）签名并提交验签，通过后拿到 flag。

## PoC

原文核心还原代码（未执行）：
```python
from hashlib import sha512

data = s2h("admins")                 # 与 sign() 内一致：字符串转 hex 串
k = nonce(data, q)                   # 复算服务端确定性 nonce
h = int(sha512(data).hexdigest(), 16)
priv = ((((s1 * k) % q - h) % q) * modinv(r1, q)) % q   # 反解私钥
print(priv)

(r, s) = sign("admins")              # 自检：应等于收到的 (r1, s1)
assert r == r1 and s == s1
print(sign("admin"))                 # 伪造 admin 的签名
```
其中 `nonce(msg, num)` 为目标签名代码中的原函数（`d=int(str(int(i)*3141592653)[-6:])`、`n += num % d`、`n = (num - n) % d`），`s2h` 把字符串逐字符转十六进制拼接。

## 变体与关联

- 与 `k` 复用的关系：若同一 k 签两条不同消息，属 `[[crypto-ecc-ecdsa-nonce-reuse-private-key-recovery]]` 的 DSA 版；本卡不需要两条签名，单条公开签名 + 可复算 k 即可。
- 同类“可预测 nonce”：ECDSA 由公开种子确定性派生 k 见 `[[crypto-ecc-ecdsa-predictable-nonce-public-seed-recovery]]`；DSA 已知 nonce 关系/LCG 变体见 `[[ctf-crypto-dsa-known-nonce-offset-two-signatures-key-recovery]]`、`[[ctf-crypto-dsa-lcg-nonce-groebner-private-key-recovery]]` 等（那些需要两次签名或未知参数，本卡为 k 完全公开可算）。
- 变体：k 由固定常量、时间戳、计数器、弱 PRNG（如 Python random 种子）等派生且可预测时，同样直接反解 x。

## 检测与防御

- 不要自行实现 nonce 生成，使用 RFC 6979 确定性签名（k 由私钥与消息摘要经 HMAC 派生，公开方无法复算）。
- 若自实现，k 必须来自密码学安全随机源并保密；禁止 `k` 依赖任何仅由消息/公开参数决定的函数。
- 检测：审计签名代码里的 `k =` 赋值，排查与消息哈希、公开参数、固定常量、时间戳或弱 PRNG 的关系；一旦 k 可复算，立即换私钥并重签。
