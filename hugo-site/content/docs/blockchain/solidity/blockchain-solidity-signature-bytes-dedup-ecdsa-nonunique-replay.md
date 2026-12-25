---
id: blockchain-solidity-signature-bytes-dedup-ecdsa-nonunique-replay
title: Solidity 以签名字节而非消息摘要做重放去重：ECDSA 延展性/紧凑签名/任意 k 生成等价新签名绕过 nullifier
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-signature-bytes-dedup-ecdsa-nonunique-replay
tags:
- solidity
- ecdsa
- ecrecover
- signature
- replay
- malleability
- erc-2098
- nullifier
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-11'
verification:
  verified_by: V1059
  verified_at: '2026-12-11T03:02:02+08:00'
  notes: 已对照原文0x01/0x02/0x03核对：ecrecover延展性s=N-s并翻转v、ECDSA.recover接受ERC-2098 64字节紧凑签名、任意k重签，三者均产生同一digest的不同字节有效签名，绕过以signatureHash/nullifiers[signature]的签名字节去重；PoC与原文一致；原文pragma 0.8.28为题目环境版本，无受影响区间未填versions
url: /docs/blockchain/solidity/blockchain-solidity-signature-bytes-dedup-ecdsa-nonunique-replay/
draft: false
kb_aliases:
- ECDSA 签名重放
- signatureHash 去重绕过
- s=N-s 延展性
- ERC-2098 紧凑签名重放
- 任意 k 生成多个有效签名
- ecrecover 签名不唯一
---

## 一句话结论

合约如果以“签名字节（v,r,s 或其哈希）”作为已用签名去重/防重放的键，就会漏掉 ECDSA 签名对同一消息并不唯一这一事实：同一个 digest 的签名可以换成 `(r, N-s, 翻转 v)` 的延展形式、换成 ERC-2098 的 64 字节紧凑编码、或用非 RFC-6979 的任意 k 重新签出无数个字节不同的签名，而它们恢复出的 signer 完全相同——每一个都能通过去重检查，从而用旧签名重放受保护操作。

## 原理

- **ECDSA 签名非唯一**：对同一个 `message_hash` 与私钥，`r` 固定时存在两个合法的 `s` 值 `s` 与 `N-s`（N 为 secp256k1 曲线阶），对应 `v` 互换 27/28；两者都能恢复出同一地址。这就是签名延展性（malleability）。
- **ERC-2098 紧凑签名**：把 65 字节的 `r||s||v` 压成 64 字节 `r||yParityAndS`，其中 `yParityAndS = (yParity << 255) | s`。canonical 与 compact 两种编码都能被 `ECDSA.recover` 解析出同一个 signer，但字节完全不同。
- **任意 k**：以太坊签名规范基于 RFC-6979 用确定性 k 生成唯一签名；而 `ecrecover`（以及 `ECDSA.recover`）只验证数学关系，不关心 k 是否合规。用随机 k 对同一 digest 重签，可以得到无数个 `(v,r,s)` 不同但都有效的签名。
- **为什么会被绕过**：合约常见写法是 `if (nullifiers[signature]) revert; nullifiers[signature] = true;`，其中 `signature` 是原始签名字节或 `keccak256(v,r,s)`。检查的粒度是“字节串是否出现过”，而不是“这个消息摘要是否已被消费”；只要生成一个字节不同但同样有效的签名，去重表就认为它是全新的。
- **正确做法**：防重放应去重 `digest`（消息哈希）或使用服务端/合约侧的 nonce，确保同一消息只能被消费一次；`ECDSA.recover` 拒绝高半阶 `s` 只解决延展性，并不能解决紧凑编码与任意 k 导致的“多签名”问题。
- **补充**：`ecrecover` 预编译不检查 `s` 范围与 `v` 取值，延展签名可以直接使用；OpenZeppelin `ECDSA.recover` 会拒绝 `s > N/2` 与非法 `v`，但会把 64 字节输入按 ERC-2098 解析，所以紧凑形式仍然畅通。

## 触发条件

- 合约需要校验用户签名来执行特权操作（改配置、开箱、提款等）或多用户份额累加。
- 防重放逻辑以签名字节（`bytes signature` 或 `keccak256(v,r,s)`）作为 mapping 键或唯一标识。
- 攻击者能拿到一个已经被使用/公开的合法签名（链上数据、交易记录、前端接口）。
- 签名验签使用 `ecrecover` 或 `ECDSA.recover`，但没有对 digest/nonce 做去重。

## 利用步骤

1. 从链上或交互记录中取一个已经使用过的合法签名 `(v, r, s)` 及其对应消息。
2. 构造等价新签名，任选一种：
   - 延展性：`s' = N - s`，`v' = 28 if v == 27 else 27`，`r' = r`（直接对 `ecrecover` 有效）。
   - 紧凑编码：保持 `s` 不变，把 `v` 的奇偶位并入 s 的最高位，输出 64 字节 `r || yParityAndS`（对 `ECDSA.recover` 有效）。
   - 任意 k：用随机 k 按 ECDSA 公式重签同一 `message_hash`（不固定 k 的脚本见 PoC）。
3. 用新签名字节提交到合约的去重接口；`nullifiers[signature]` 未命中，验签恢复出同一 signer，操作被重放。
4. 若合约同时限制单次调用，可重复步骤 2-3 生成更多签名。

## PoC

延展性变换：

```python
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

def create_malleable_signature(original_v, original_r, original_s):
    new_s = hex(N - original_s)[2:].zfill(64)
    new_v = 28 if original_v == 27 else 27
    return new_v, original_r, new_s
```

ERC-2098 紧凑编码（canonical 65B 与 compact 64B 均被 ECDSA.recover 接受）：

```python
def to_compact(r, s, yParity):
    return {"r": r, "yParityAndS": (yParity << 255) | s}

def to_canonical(r, yParityAndS):
    return {"r": r, "s": yParityAndS & ((1 << 255) - 1), "yParity": yParityAndS >> 255}
```

任意 k 重签（同一 digest 得到无数有效签名）：

```python
import secrets
from eth_keys.constants import SECPK1_N as N, SECPK1_G as G
from eth_keys.backends.native.jacobian import inv, fast_multiply

def ecdsa_sign_random_k(msg_hash, private_key_int):
    z = int.from_bytes(msg_hash, 'big')
    k = 1 + secrets.randbelow(N - 1)
    r, y = fast_multiply(G, k)
    s_raw = inv(k, N) * (z + r * private_key_int) % N
    v = 27 + ((y % 2) ^ (0 if s_raw * 2 < N else 1))
    s = s_raw if s_raw * 2 < N else N - s_raw
    return v, r, s
```

## 变体与关联

- 变体：把去重键从 signature 改为 `digest` 后，延展性、紧凑签名、任意 k 都无法重放同一消息；若必须保留 signature 键，需同时拒绝高半阶 s、只接受一种编码，并校验 nonce。
- 变体：`ECDSA.recover` 的低半阶检查能挡住纯延展签名，但挡不住 ERC-2098 与任意 k，所以“已经用了 OpenZeppelin”不等于安全。
- 关联：多签权重累加只防相邻重复导致的交替重放（另一种去重逻辑缺陷）；ECDSA nonce 复用/部分泄露导致私钥恢复的密码学攻击。
- 边界：合约对每条消息引入一次性随机数并绑定调用者时，等价签名无法复用；服务端侧若同样以签名去重也会中招。

## 检测与防御

- 检测：合约出现 `mapping(bytes => ...)`, `nullifiers[signature]`, `keccak256(abi.encodePacked(v,r,s))` 之类的签名字节去重键；同一 digest 在链上出现多个不同 signature 的调用。
- 防御：以 `message_hash`/digest 或每用户 nonce 作为一次性消费键；验签使用 `ECDSA.recover` 并显式校验 `s` 范围与 `v`，不接受混合编码。
- 加固：消息中包含 `address(this)`、`chainid`、调用者与 nonce，避免跨合约/跨链重放；对敏感操作做链上事件与速率限制。
