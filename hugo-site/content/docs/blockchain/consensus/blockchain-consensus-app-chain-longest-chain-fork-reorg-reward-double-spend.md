---
id: blockchain-consensus-app-chain-longest-chain-fork-reorg-reward-double-spend
title: 应用自实现的 UTXO 区块链（账本存 session、低难度 PoW、按最高 height 取主链）上的最长链分叉双花：从创世块/早期块分叉自挖更高链让原主链后续块作废，同一 UTXO 反复触发「余额达标即发奖」状态机
type: scenario
domain: blockchain
path: blockchain/consensus
technique: app-level-utxo-chain-longest-chain-fork-reorg-reward-double-spend
tags:
- blockchain
- consensus
- longest-chain
- fork
- reorg
- double-spend
- pow
- utxo
- session
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1461
  verified_at: '2026-12-21T07:09:38+08:00'
  notes: 已对照原文核对；源码函数名、难度参数、主链取 max(height) 与分叉叠块步骤均与原文一致；原文有完整 EXP 实证，非推演。
url: /docs/blockchain/consensus/blockchain-consensus-app-chain-longest-chain-fork-reorg-reward-double-spend/
draft: false
kb_aliases:
- 区块链 51% 攻击 应用层
- 最长链分叉双花
- 自挖分叉链重组
- block reorg 双花
- 低难度 PoW 分叉
- 余额达标反复领奖
---

## 一句话结论

当 Web 应用自己实现一条 UTXO 区块链（账本在 Flask session 里，`find_blockchain_tail` 取 height 最大的块为主链，`calculate_utxo` 沿 prev 回溯重算余额）、且 PoW 难度低到单机可暴破（`difficulty = int('00000'+'f'*59, 16)`，约 20 bit）、没有其他矿工竞争时，攻击者可以像「51% 攻击」一样从创世块或更早的块分叉，自挖一条更长的链；按最长链规则主链切换后，原主链上后续的块（他人的转账块 / 服务端把商店余额转去冷钱包的块）被作废，同一笔 UTXO 在新链上重新生效——对「余额达到阈值即发奖」这类业务状态机，每次发奖后从发奖前的块再分叉一次即可反复领奖。

## 原理

- **主链选择**：`find_blockchain_tail()` 用 `max(session['blocks'].values(), key=lambda b: b['height'])` 取最高块（tail）；`calculate_utxo(tail)` 从 tail 沿 `prev` 回溯到 `session['genesis_block_hash']` 再顺序重放交易得到 UTXO 集合，`calculate_balance` 汇总各地址余额。也就是说**谁的 height 大谁就是主链**，被分叉抛弃的块里的交易全部不算数。
- **低难度 PoW**：`block['hash'] = hash_block(block)`（hash 为 `sha256(md5(x))` 系的 hash_reducer 链），要求 `int(block['hash'],16) < difficulty`；`difficulty = int('00000'+'f'*59, 16)` → 前 20 个 bit 必须为 0。nonce 是任意字符串（≤128 字节），本地写循环 `nonce = 0,1,2,...` 逐个算 hash 即可出块（期望约 2^20 次）。原文：真要有 100 个用户都在抢着算 nonce 才构成算力竞争（真 51% 攻击）；本题无人竞争，只要造出比当前最长链更长（height 更大）的链即可。
- **双花（原文推演）**：原链：创世块给银行发行 1,000,000 → 块 2(1) 黑客转走 999,999 给银行留 1 → 块 3(1) 空块（height 2）。攻击者从创世块分叉：块 2(2) 用银行对创世 UTXO 的签名把 1,000,000 转给商店，再叠空块 3(2)、4(1)（height 3）→ 比原链长 → 主链切到分叉链，块 2(1) 作废，商店余额 1,000,000 → 服务端确认「商店收到 1,000,000」发一颗奖品，并随即自动追加一个块把商店的钱转到冷钱包地址。
- **第二次领奖**：从服务端追加块之前的那个块（如块 4(1)）再分叉，追加空块：块 5(2) 与服务器块同 height，`max` 在并列时不保证选谁（原文「少则一次多则两次」）；若没选中自己的块，再加块 6(1) 让 height 超过 → 服务器那个「转走商店余额」的块作废，商店又有 1,000,000 → 再发一颗奖品 → 拿 flag。
- **为何能任意 append（约束）**：块必须挂在已存在的块 hash 上（`prev` 必须 `in session['blocks']`）；块内交易必须有合法签名（见关联的签名重放卡）；转出的钱必须是已在 UTXO 集合里的（不能凭空造 200 万）；`len(session['blocks']) > 50` 会抛异常（块数上限）；`append_block` 校验 `block_hash <= difficulty`。
- **和真 51% 的关系**：都是「最长链为准 + 攻击者独立构造一条更长链让既有块作废」的同一原理；真链上需要 >50% 算力持续跑赢诚实网络，这里是难度低 + 无竞争，单个攻击者就是全部「算力」。

## 触发条件

- 链的共识是「最长链（height 最大）为准」，且应用在 tail 上即时计算余额/状态并据此发奖/交付；
- 没有确认数/最终性：刚追加的块可被后来更高的分叉链作废（无 reorg 限制）；
- 攻击者可自由提交区块（append 接口），PoW 难度可被单机完成，无其它矿工竞争；
- 对同一笔 UTXO 有可重放的合法签名可用（用于把 UTXO 转给商店；见 [[blockchain-consensus-utxo-tx-signature-not-bind-outputs-replay-spend]]）；
- 无「防重放/一次性状态」约束阻止同一 UTXO 在分叉后再次生效。

## 利用步骤

1. 从首页/区块浏览器读出 `genesis_block_hash`、blocks、各地址余额与 UTXO 列表。
2. 从创世块（或更早的块）构造分叉：第一块放一笔交易，把目标 UTXO 转给商店（签名复用），`prev` 指向该块 hash，暴破 nonce 满足 PoW。
3. 在该块后继续追加空块（`transactions=[]`），让分叉链 height 严格大于当前 tail。
4. 按顺序 POST 提交这些块；分叉链成为主链后商店余额达到 1,000,000，服务端发奖并自动追加「把商店余额转去冷钱包」的块。
5. 记住服务端追加块之前的块（例：块 4(1)），从它再分叉：追加空块直到 height 超过服务端块（并列时 `max` 可能选到服务端块，就再加一块），商店余额再次满足阈值 → 第二颗奖品 → 拿 flag。
6. 若并列时 `max` 选中了服务端块，重复追加空块（原文：少则一次多则两次）。

## PoC

```python
def pow(b, difficulty, msg=""):
    nonce = 0
    while nonce < (2**32):
        b['nonce'] = msg + str(nonce)
        b['hash'] = btc.hash_block(b)          # sha256(md5(...)) 系 hash_reducer
        if int(b['hash'], 16) < difficulty:
            return b
        nonce += 1

def empty_block(msg, prev_hash):
    b = {"prev": prev_hash, "transactions": []}
    return pow(b, btc.DIFFICULTY, msg)

# 从创世块分叉：把创世 UTXO 的 1,000,000 转给商店（复用链上已公开的银行签名）
block1 = {"prev": genesis_hash, "transactions": [tx_to_shop]}
block1 = pow(block1, btc.DIFFICULTY)
b2 = empty_block("e1", block1["hash"])
b3 = empty_block("e2", b2["hash"])        # height 超过原链 -> 主链切换，发奖 1，服务器追加转冷钱包块
b4 = empty_block("e3", b3["hash"])        # 从服务端块之前再分叉，height 与服务器块并列
b5 = empty_block("e4", b4["hash"])        # height 超过 -> 服务器转冷钱包块作废，商店又有 1,000,000 -> 再发奖
# 依次提交 block1,b2,b3,b4,b5（POST /create_transaction），再访问 /flag
```

## 变体与关联

- [[blockchain-consensus-pow-51-percent-majority-hashpower-reorg-double-spend]]：真实 PoW 链上的 51% 算力重组双花（理论、概率模型）；本卡是应用自实现链、低难度 PoW + 无竞争下的「单人 51%」。
- [[blockchain-consensus-utxo-tx-signature-not-bind-outputs-replay-spend]]：同文前置：UTXO 签名不绑定交易内容，可用链上公开签名把 UTXO 转给商店。
- [[blockchain-consensus-selfish-mining-private-chain-withhold-fork]]、[[blockchain-consensus-hardfork-transaction-replay-double-spend]]、[[blockchain-consensus-dpos-deterministic-shuffle-ddos-consecutive-fork-double-spend]]：其它分叉/双花变体。
- 变体：`max` 并列取块不唯一 → 需多铺一个空块；把「发奖」换成「交易所入账」「确认订单」等任何基于当前余额/状态的动作同理；难度升高时需真实算力（另可留意 `append_block` 的 difficulty 默认值为 `int('f'*64, 16)`、init 等内部调用不传难度即不校验 PoW 的弱环节）。

## 检测与防御

- 链侧：给「入账/发奖」加确认数（等 N 个块）/最终性，不因更高的分叉链回滚已发奖状态；出现同 height 多条分叉时要求更多块或按规则仲裁；记录并拒绝过深的 reorg。
- 业务侧：发奖与余额变动做成一次性（状态与具体 tx/block 绑定），不按「当前余额 == 阈值」这种可重放条件判断。
- 提高 PoW 难度 / 改用真实公链；限制空块与块数；对短时间大量 append、从旧 hash 分叉的链做检测。
