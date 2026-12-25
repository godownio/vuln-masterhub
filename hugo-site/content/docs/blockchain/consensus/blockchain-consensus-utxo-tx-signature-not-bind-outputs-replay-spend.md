---
id: blockchain-consensus-utxo-tx-signature-not-bind-outputs-replay-spend
title: UTXO 交易签名只签 input utxo id、不绑定 outputs 与 tx hash：链上已公开的合法签名可原样重放，重新组装 input/outputs 把该 UTXO 花到攻击者指定地址
type: scenario
domain: blockchain
path: blockchain/consensus
technique: utxo-tx-signature-only-over-input-id-replay-spend
tags:
- blockchain
- consensus
- utxo
- signature
- replay
- transaction-malleability
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1461
  verified_at: '2026-12-21T07:09:45+08:00'
  notes: 已对照原文核对；sign_input_utxo 只签 input utxo id、append_block 验签后再重算 tx hash、原文 EXP 复用链上签名转给商店，均一致。
url: /docs/blockchain/consensus/blockchain-consensus-utxo-tx-signature-not-bind-outputs-replay-spend/
draft: false
kb_aliases:
- UTXO 签名重放
- 签名不绑定交易内容
- sign_input_utxo 只签 utxo id
- 签名未覆盖 tx hash
- 交易签名重放改收款地址
---

## 一句话结论

链用 UTXO 模型且 `sign_input_utxo(input_utxo_id, privkey)` 只对「输入 UTXO 的 id」做 RSA 签名、`verify_utxo_signature(utxo['addr'], utxo_id, signature)` 也只拿 utxo 所有者地址和 utxo_id 验签；交易哈希在校验之后才重算，签名从未覆盖 outputs/金额/收款地址/tx hash。于是链上任何公开过的合法签名都能被原样重放：套进自己重新组装 input/outputs 的交易里，append 时验签照过，同一个 UTXO 就按攻击者的意愿被花掉（原文用创世块里银行对 1,000,000 UTXO 的签名，把它整笔转给商店）。

## 原理

- **签名生成**：`create_tx` 里 `'signature': [sign_input_utxo(id, privkey_from) for id in input_utxo_ids]`，而 `sign_input_utxo(input_utxo_id, privkey) = rsa.sign(input_utxo_id, privkey, 'SHA-1')` —— 被签名的内容只有 input UTXO 的 id 字符串，不含任何 output。
- **验签路径**：`append_block` 对每个 input 调 `verify_utxo_signature(utxo['addr'], utxo_id, signature)` → `rsa.verify(utxo_id, signature.decode('hex'), addr_to_pubkey(address))`（地址即公钥 hex，`addr_to_pubkey` 直接 `rsa.PublicKey(int(address,16), 65537)`）。它只证明「该 UTXO 的拥有者对 utxo_id 签过名」，不涉及交易内容。
- **tx hash 不参与验签**：`append_block` 在校验循环末尾才 `tx['hash'] = hash_tx(tx)`（重新算），而验签从不读取 `tx['hash']`；把 outputs 改掉并重算 `tx['hash']` 的伪造交易照样通过。原文：「在生成 sign 的时候没有将使用签名的交易 hash 计算进去，导致在验证的时候没有验证 sign 和交易 hash 的对应，所以只要有一个 sign，就可以不断的利用这个 sign append 区块」。
- **重放来源**：区块浏览器/首页把整条链 `session['blocks']` 的 JSON 原样打出来（`Blockchain Explorer: json.dumps(session['blocks'])`）；攻击者从其中已公开的交易（如块 2(1) 里那条「黑客转走 999,999、银行留 1」的 tx）抄下 `(input utxo id, signature)`。
- **原文实例**：创世块给银行 1,000,000 的 UTXO；块 2(1) 的交易带着银行对该 UTXO 的签名。攻击者取 `input=utxo_id`、`signature=该签名`，构造 `output=[{amount: 1000000, addr: 商店地址}]` 的新交易并重算 `hash_utxo`/`hash_tx` → 验签通过 → 1,000,000 转给商店。
- **边界**：重放在「该 UTXO 在目标链状态下未花费」时有效——`if utxo_id not in utxos: raise invalid id of input utxo`。若已被花过，可配合最长链分叉（见关联卡）让它的花费块作废、让 UTXO 重新可用；原文即同一签名不断 append 块反复花同一 UTXO。

## 触发条件

- 交易签名只覆盖 input utxo id（或只覆盖部分字段），不绑定 outputs / 金额 / 收款地址 / tx hash；
- 能拿到某个 UTXO 的有效签名（链上公开、接口泄露、自己签过的交易）；
- 该 UTXO 在当前链状态下未花费（或可用分叉/重组回到未花费）；
- 能提交区块/交易（append 接口）。

## 利用步骤

1. 从首页/explorer 的 blocks JSON 找出带合法签名的交易（如块 2(1) 的 tx：input 为创世 UTXO、signature 为银行签名）。
2. 抄下 `(utxo_id, signature)`。
3. 组装新交易：`input=[utxo_id]`，`output=[{amount:1000000, id:uuid4(), addr:<商店/攻击者地址>}]`，`signature=[signature]`；调 `hash_utxo` 算每个 output 的 hash，再 `hash_tx` 算 `tx['hash']`。
4. 放进新区块（`prev` 指已存在的块 hash，nonce 满足 PoW）→ POST 提交。
5. `append_block` 对 input 验签 `rsa.verify(utxo_id, signature, pubkey(utxo['addr']))` 通过 → 该 UTXO 按攻击者指定的 outputs 被花掉。
6. 之后可继续把同一签名套进从同一块分叉的其它区块里（配合最长链分叉卡）反复使用同一 UTXO。

## PoC

```python
# 从链上公开交易里抄来的 (input utxo id, signature) —— 原样重放
tx = {
    "input": [utxo_id],                    # 创世块给银行的 1,000,000 UTXO id
    "output": [{"amount": 1000000, "id": str(uuid.uuid4()), "addr": shop_address}],
    "signature": [reused_signature],        # 块 2(1) 里的银行签名
}
tx["output"][0]["hash"] = hash_utxo(tx["output"][0])
tx["hash"] = hash_tx(tx)                    # 验签不看它，重算即可
block = {"prev": genesis_hash, "transactions": [tx]}
block = pow(block, DIFFICULTY)              # nonce 暴力满足 PoW
# POST /create_transaction 提交 block
```

## 变体与关联

- [[blockchain-consensus-app-chain-longest-chain-fork-reorg-reward-double-spend]]：同文后续——用重放签名造出分叉块后，靠最长链规则让原主链块作废并重复领奖。
- [[blockchain-consensus-bitcoin-cve-2010-5141-pushdata4-scriptsig-swallow-checksig-bypass]]、[[blockchain-consensus-bitcoin-cve-2018-17144-checkblock-duplicate-input-skip]]：Bitcoin 的签名/双花类共识漏洞（不同机制）。
- [[blockchain-consensus-hardfork-transaction-replay-double-spend]]（跨链重放）、[[blockchain-solidity-signature-bytes-dedup-ecdsa-nonunique-replay]]（ECDSA 签名可塑/重放）。
- 变体：签名只覆盖 input id → 改收款地址/金额；只签部分字段（缺 amount、chain id、nonce）同理；比特币式 SIGHASH_ALL 把 outputs 也纳入签名即可修。
- 边界：如果 verify 时要求「签名 = sign(tx hash)」或 tx hash 的计算包含签名本身（使交易内容被哈希绑定），该重放不成立。

## 检测与防御

- 签名必须覆盖完整交易摘要（inputs、outputs、金额、chain id / 域分离 / nonce），验签时重算 tx hash 并对其验签（类似 SIGHASH_ALL）；tx hash 应把 signature 一并纳入或独立做完整性校验。
- 不要把整条链（含签名原文）在浏览器/接口里原样暴露。
- 检测：同一 signature 出现在多个 tx / 同一 utxo_id 出现在多笔交易；outputs 与 utxo 所有者历史交易不一致的验签通过交易。
