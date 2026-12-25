---
id: blockchain-solidity-blockhash-current-block-zero-misuse
title: blockhash(block.number) 恒为 0：把“当前区块哈希”当随机数的合约结果退化为公开输入的确定函数（deal() %52 洗牌可预测）
type: scenario
domain: blockchain
path: blockchain/solidity
technique: blockhash-current-block-zero-random-misuse
tags:
- blockchain
- ethereum
- evm
- solidity
- randomness
- blockhash
- current-block
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1299
  verified_at: '2026-12-15T08:44:01+08:00'
  notes: 已对照原文全文与 4 张图核对：blockhash(block.number) 恒为 0 的 EVM 语义、deal() %52 与 sha3(sha3(blockhash(block.number),_seed),now) 的 random() 示例、图 02 log(block.number)=1150001 与图 03/04 两次 deal 结果 20/49 均与原文一致；与 256-blocks-zero 卡（记录后过期）触发条件不同，理由成立；原文无版本，affected_versions 留空正确；未实测
url: /docs/blockchain/solidity/blockchain-solidity-blockhash-current-block-zero-misuse/
draft: false
kb_aliases:
- blockhash 当前块为 0
- block.blockhash(block.number) 随机数
- 洗牌随机数预测
- deal 52 取模
- 当前区块哈希恒零
---

## 一句话结论

EVM 执行交易时“当前区块”的哈希尚未产生，`block.blockhash(block.number)` 恒返回 0（对当前块与未来块同理）；合约若误把当前块哈希当随机源（如 `keccak256(block.blockhash(b), player, cardNumber, timestamp) % 52` 洗牌，`b = block.number`），该哈希项实际是常量 0，结果退化为 player/cardNumber/timestamp 的确定函数，攻击者可提前算出或在同一交易里复算预测。

## 原理

- **EVM 语义**：`block.blockhash(n)` 只对最近的有限个历史块（现行为 256 个）有值；对当前块 `block.number`（以及未来块）恒返回 0。原文：“在 EVM 中执行事务的那一刻，由于显而易见的原因，尚未知道正在创建的块的 blockhash，并且 EVM 将始终为零。”部分合约误以为当前块哈希在运行时已知并拿它当随机源。
- **例 1：deal() 洗牌（52 取模）**：
  ```solidity
  function deal(address player, uint8 cardNumber) internal returns (uint8) {
    uint b = block.number;
    uint timestamp = block.timestamp;
    return uint8(uint256(keccak256(block.blockhash(b), player, cardNumber, timestamp)) % 52);
  }
  ```
  `block.blockhash(b)` = `blockhash(block.number)` = 0 → 结果 = `keccak256(0, player, cardNumber, timestamp) % 52`。原文把结果 log 出来执行两次，得到 20 / 49（图 03/04），说明结果可由外部算出/预测。
- **例 2：链式 seed**：
  ```solidity
  function random(uint64 upper) public returns (uint64 randomNumber) {
    _seed = uint64(sha3(sha3(block.blockhash(block.number), _seed), now));
    return _seed % upper;
  }
  ```
  `blockhash(block.number)` 为 0，`now` 公开，`_seed` 是状态变量可经 web3 读取——全部输入公开 → 可预测。
- **为什么成立**：区块哈希只有在区块产生后才有定义，合约不可能读到自己所在块的哈希；因此“当前块哈希随机”在任何 EVM 版本都不成立（未来块 `blockhash(block.number + k)` 同样为 0）。

## 触发条件

- 合约在交易执行中用 `blockhash(block.number)` 或 `blockhash(block.number + n)`（当前/未来块）作为随机数种子/洗牌来源。
- 其余输入（player、cardNumber、timestamp、`_seed` 等）为参与者已知或可读（storage、区块字段）。
- 奖励/牌面/胜负由该结果决定。

## 利用步骤

1. 审计合约，搜索 `blockhash(block.number)` / `blockhash(block.number + ...)` 用法。
2. 确认该项恒为 0，随机数 = `keccak256(bytes32(0), 其余公开输入) % N`。
3. 在攻击合约同一交易里复算（用同样的 `block.timestamp`/参数），或离线枚举可控参数（如 cardNumber）找到对自己有利的结果。
4. 需要其它状态输入时用 `getStorageAt`/公开 getter 读取后代入。

## PoC

```solidity
// 风险代码（原文 deal）
function deal(address player, uint8 cardNumber) internal returns (uint8) {
  uint b = block.number;
  uint timestamp = block.timestamp;
  return uint8(uint256(keccak256(block.blockhash(b), player, cardNumber, timestamp)) % 52);
}

// block.blockhash(block.number) 恒为 0，等价于：
// keccak256(bytes32(0), player, cardNumber, block.timestamp) % 52
// 攻击合约在同一交易内按相同参数复算即可预测，或离线枚举 cardNumber
```

```text
# 原文 log 输出两次执行结果：20、49（证明结果可由已知输入复算）
```

## 变体与关联

- [[blockchain-solidity-blockhash-prev-block-randomness-predict]]（`blockhash(block.number - 1)` 上一块哈希：已确定，可同交易预测）。
- [[blockchain-solidity-blockhash-256-blocks-zero-predict]]（过去块超出 256 块窗口同样返回 0）。
- [[blockchain-solidity-block-variable-seed-randomness-predict]]（block.number/timestamp/coinbase/difficulty 等区块变量种子）。
- 变体：`blockhash(block.number + k)` 未来块同样返回 0；`blockhash(0)` 等。

## 检测与防御

- 审计：grep `blockhash(block.number`、`blockhash(block.number +`，这类“当前/未来块哈希随机”一律失效。
- 防御：使用 Chainlink VRF 或 commit-reveal；不要用 `blockhash` 当前/未来块作随机源；若只能用块哈希，也应明确其可预测性并避免资金相关逻辑。
