---
id: blockchain-solidity-block-variable-seed-randomness-predict
title: 区块公共变量当随机数种子可预测：block.number 奇偶 / sha3(block.timestamp)%2 / coinbase+difficulty+sender 组合抽奖均可提前算出
type: scenario
domain: blockchain
path: blockchain/solidity
technique: block-variable-seed-randomness-prediction
tags:
- blockchain
- ethereum
- evm
- solidity
- randomness
- block-number
- block-timestamp
- coinbase
- difficulty
- lottery
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1299
  verified_at: '2026-12-15T08:43:58+08:00'
  notes: 已对照原文全文与 4 张图核对：now/coinbase/difficulty/gaslimit/number/timestamp 区块变量种子、Lottery block.number%2、EtherLotto sha3(block.timestamp)%2、Ethraffle_v4b coinbase/difficulty/msg.sender 组合、图 01 block(now)=1562476039 均与原文一致；原文无 PoC，卡内已标注示意；原文无版本，affected_versions 留空正确；未实测
url: /docs/blockchain/solidity/blockchain-solidity-block-variable-seed-randomness-predict/
draft: false
kb_aliases:
- 区块变量随机数
- block.number 取余
- block.timestamp 随机数
- Ethraffle 预测
- 区块字段当随机种子
---

## 一句话结论

Solidity 合约若用 `block.number`、`block.timestamp`/`now`、`block.coinbase`、`block.difficulty`、`block.gaslimit` 等区块公共变量做随机种子或胜负判定，这些值对所有参与者和矿工都是公开/可影响的，且攻击合约能在同一交易里读到同样的值——攻击者可提前算出结果，写攻击合约只在条件有利时调用（如 `block.number % 2 == 0` 才 `makeBet`），或在开奖可算时提前占据中奖位置（`block.coinbase`/`msg.sender`/`block.difficulty` 组成的 keccak 抽奖），实现 100% 命中或任意提高中奖率。

## 原理

- **区块字段是确定且公开的**：原文列出常被误用的区块变量：`now`（当前时间戳）、`block.coinbase`（矿工地址）、`block.difficulty`（挖矿难度）、`block.gaslimit`、`block.number`（区块高度）、`block.timestamp`。这些值可被矿工计算/影响，也能通过区块得到；攻击者拿到这些公共信息后即可计算预测随机数。
- **例 1：`block.number % 2` 判定（Lottery.makeBet）**：`bool won = (block.number % 2) == 0;` 赢则把 `msg.value` 退回。攻击合约在调用前 `require(block.number % 2 == 0)`（不满足就不调用），每次都能落在 won 分支——100% 命中。
- **例 2：`sha3(block.timestamp)`（EtherLotto.play）**：`var random = uint(sha3(block.timestamp)) % 2;`，`random == 0` 获奖（`msg.sender.transfer(pot - FEE_AMOUNT)`）。`block.timestamp` 可预测（且矿工可在一定范围内调整），攻击合约同一交易内可读 `block.timestamp` 先算 `sha3(...) % 2`，只在该值为 0 时 `play()`。
- **例 3：组合种子抽奖（Ethraffle_v4b.chooseWinner）**：`seed1 = contestants[uint(block.coinbase) % totalTickets].addr; seed2 = contestants[uint(msg.sender) % totalTickets].addr; seed3 = block.difficulty; randHash = keccak256(seed1, seed2, seed3); winningNumber = uint(randHash) % totalTickets; winningAddress = contestants[winningNumber].addr;`。`totalTickets` 固定（50），seed1/seed2/seed3 均可由参与者提前获取/预知（`msg.sender` 取决于最后买票者），于是 `randHash` 与 `winningNumber` 可算；获胜地址由位置决定，攻击者可在买下最后一张票前算出中奖位置并提前占据（还可利用 `gaps` 复用机制/选择 `msg.sender` 影响 seed2），把中奖概率提高到接近必中。
- **为什么成立**：链上数据透明 + EVM 确定性执行，所谓“随机数”只是公开区块字段的确定函数；矿工还可主动微调 timestamp/difficulty/coinbase 等字段。

## 触发条件

- 合约的随机数/胜负逻辑直接使用任一区块公共字段（`now`/`block.timestamp`、`block.number`、`block.coinbase`、`block.difficulty`、`block.gaslimit`）或其哈希/取模/组合。
- 攻击者能部署合约并在同一交易中读取相同区块字段（或事先离线计算）。
- 奖励/资产归属由该结果决定（抽奖、轮盘、发牌等）。

## 利用步骤

1. 审计合约，找 `block.*`/`now` 参与 `%`、比较或 `keccak256` 的随机判定。
2. 条件型判定（如 `block.number % 2`）→ 写攻击合约 `require(条件成立)` 后再调用目标，不满足就不发交易/直接 revert，保证 100% 成功。
3. 组合种子型（如 Ethraffle）→ 先算出 `winningNumber`，在买票阶段利用缺口数组（gaps）/地址选择/成为最后买票者（`msg.sender` 进入 seed2）把中奖位置占为己有。
4. timestamp/difficulty 型 → 攻击合约内读同字段复算；必要时与矿工协同微调。

## PoC

原文无完整攻击 PoC（给出漏洞合约与思路）。核心示意：

```solidity
// 例 1：Lottery.makeBet() 的 won = (block.number % 2) == 0
contract Attack {
    Lottery target;
    function go() external {
        require(block.number % 2 == 0);   // 只在偶数块调用
        target.makeBet();
    }
}

// 例 2：EtherLotto.play() 的 random = uint(sha3(block.timestamp)) % 2
// 攻击合约：if (uint(sha3(block.timestamp)) % 2 == 0) target.play.value(10)();

// 例 3：Ethraffle_v4b.chooseWinner() 种子全部可预知
//   address seed1 = contestants[uint(block.coinbase) % 50].addr;
//   address seed2 = contestants[uint(msg.sender) % 50].addr;
//   uint seed3 = block.difficulty;
//   uint winningNumber = uint(keccak256(seed1, seed2, seed3)) % 50;
//   → 提前算出 winningNumber，买下该位置对应的票
```

## 变体与关联

- [[blockchain-solidity-blockhash-prev-block-randomness-predict]]（`blockhash(block.number-1)` 同交易预测）、[[blockchain-solidity-blockhash-current-block-zero-misuse]]（`blockhash(block.number)` 恒为 0）、[[blockchain-solidity-blockhash-256-blocks-zero-predict]]（超 256 块返回 0）、[[blockchain-solidity-private-state-storage-read]]（`_seed` 等 state 变量可存储读取）。
- 变体：`keccak256(block.timestamp, block.difficulty)` 等组合仍不增加不可预测性（输入全公开）；矿工可操控 timestamp/difficulty 区间。
- 正确方案：Chainlink VRF 或 commit-reveal；不要用区块字段直接决定资产归属。

## 检测与防御

- 审计：grep `block.number`、`block.timestamp`、`now`、`block.coinbase`、`block.difficulty`、`block.gaslimit` 参与 `%`/比较/keccak 的随机判定。
- 防御：使用 VRF/commit-reveal；避免链上公开字段进入奖金分配/开奖逻辑；监控同一地址条件性调用开奖合约的行为。
