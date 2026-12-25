---
id: blockchain-solidity-blockhash-256-blocks-zero-predict
title: 未来区块哈希随机数失效：blockhash 只保留最近 256 块，过期返回 0 使随机种子退化为常量（SmartBillions 400 ETH 案例）
type: scenario
domain: blockchain
path: blockchain/solidity
technique: blockhash-256-window-zero-random-seed
tags:
- blockchain
- ethereum
- evm
- solidity
- randomness
- blockhash
- smartbillions
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1299
  verified_at: '2026-12-15T08:43:48+08:00'
  notes: 已对照原文全文与 6 张图核对：blockhash 仅保留最近 256 块否则为 0（图 02 Note 原文）、SmartBillions 400 ETH 案例、bet()/process() 反编译与同交易预测片段、私有 pointer 偏移说明均与原文一致；PoC 注释中提及赛事的措辞改为“题目例子”；与 current-block-zero 卡触发条件（记录后超 256 块过期 vs 当前块恒 0）不同，理由成立；原文无版本，affected_versions 留空正确；未实测
url: /docs/blockchain/solidity/blockchain-solidity-blockhash-256-blocks-zero-predict/
draft: false
kb_aliases:
- 未来区块哈希预测
- blockhash 256 区块窗口
- blockhash 返回 0
- SmartBillions 攻击
- 开奖区块过期
---

## 一句话结论

合约在下注时记录 `block.number`、事后再用 `blockhash(记录的区块号)` 生成随机数（“未来区块哈希”方案）时，EVM 的 `blockhash` 只保留最近 256 个区块，超过窗口的区块号返回 0——只要开奖/领奖调用与记录点相隔超过 256 块，随机种子就退化为 0，中奖结果可事先算出（SmartBillions 彩票即因 block.number 校验不足损失 400 ETH）。

## 原理

- **EVM 语义**：`blockhash(n)` 仅对 `block.number - 256 < n < block.number` 的区块返回真实哈希，更早的（以及当前/未来）区块返回 0。原文引用的文档 Note：“The block hashes are not available for all blocks for scalability reasons. You can only access the hashes of the most recent 256 blocks, all other values will be zero.”
- **“未来区块哈希”方案**：玩家下注时合约记录其 block.number；第二步调用合约询问中奖号码时，合约从存储中检索保存的 block.number 并取 `blockhash` 做伪随机数。攻击者无法预知“记录之后”的区块哈希，看似安全，但存在 256 窗口弊端。
- **为什么可预测**：当第二次调用时保存的区块号已超出 256 块，`blockhash(saved)` 返回 0，随机种子变为 0 → 结果固定（如 `0 % n == 0`）。参与者可等待过期后按已知结果下注/开奖，或选择对自己有利的调用时机。
- **SmartBillions 案例**：合约对 `block.number` 的验证不充分，导致 400 ETH 丢失（原文引用）。
- **同区块前块预测例子**：原文另给一个反编译 `bet(arg0)`：`var0 = block.blockHash(block.number + ~0x00)`（即 `block.number - 1`，`~0` 为 -1）、`var1 = var0 % 0x03`，`var1 == arg0` 则 `storage[msg.sender,0] += 0x3e8`；攻击合约 `process()` 在同一交易内先算 `uint(blockhash(block.number - 1)) % 3` 再 `target.bet(guess1)`——说明前一区块哈希同样可同交易预测（见关联卡）。
- **私有 offset 变体**：另一种写法 `bytes32 _a = block.blockhash(block.number - pointer);` 用 private 变量 pointer 当偏移“隐藏”种子，并从哈希里挑数字（`uint8(_a[i])` 在 48..57 之间则返回 `-48`）；但链上 storage 公开，pointer 可用 `getStorageAt` 读出（见关联卡）。

## 触发条件

- 合约把过去的 `block.number` 存入状态，稍后调用 `blockhash(该块号)` 产生随机数/开奖（存储-揭秘式随机）。
- 第二次调用时间可被攻击者影响，或与记录点自然间隔超过 256 个区块。
- 合约未检查区块窗口（`block.number - saved <= 256`），也未使用 VRF/commit-reveal。

## 利用步骤

1. 读合约：找 `blockhash(savedBlockNumber)` 的“下注记录 → 稍后开奖/领奖”逻辑，确认没有存在时间/窗口校验、且随机数=该哈希取模之类。
2. 参与后等待超过 256 块（或等已记录的注单过期），此时 `blockhash(saved)` 返回 0，开奖号固定（例如 `0 % n`）。
3. 在结果可预测时下注/开奖/领奖（按其固定结果选择），获胜获利。
4. 若窗口内：退回“前一区块哈希同交易预测”路径（攻击合约在同一笔交易内先算 `blockhash(block.number-1)` 再调用）。

## PoC

原文无完整 PoC（仅思路、反编译片段与真实案例）。风险模式与判定：

```solidity
// 风险模式：先记块号，后取 blockhash 做随机
uint savedBlock = block.number;          // 下注时记录
// ... 超过 256 个区块之后 ...
bytes32 h = blockhash(savedBlock);       // 过期 → bytes32(0)
uint rand = uint(h) % 3;                 // 恒为 0（结果固定）
```

```text
# 原文 bet() 反编译片段（前一区块哈希可同交易预测的题目例子）
var0 = block.blockHash(block.number + ~0x00)   // = blockhash(block.number - 1)
var1 = var0 % 0x03
if (var1 != arg0) { storage[msg.sender,1] = 2; return; }
else             { storage[msg.sender,0] += 0x03e8; storage[msg.sender,1] = 2; }

// 攻击合约 process()（同交易预测）
bytes32 guess = block.blockhash(block.number - 0x01);
uint guess1 = uint(guess) % 0x03;
target.bet(guess1);
```

## 变体与关联

- [[blockchain-solidity-blockhash-prev-block-randomness-predict]]（前一区块哈希同交易预测，Ethernaut CoinFlip 型）：本卡是其“未来区块哈希 + 256 窗口过期返回 0”变体，触发条件是两次调用相隔 >256 块。
- [[blockchain-solidity-private-state-storage-read]]（`blockhash(block.number - pointer)` 的 private 偏移 pointer 用 getStorageAt 读出即可照样预测）。
- [[blockchain-solidity-evm-guess-honeypot-detection]]（猜谜蜜罐的管理员抢跑改哈希变体）。
- 防御/正确方案：Chainlink VRF 等可验证随机函数，或 commit-reveal；如不得不用块哈希，至少校验 `block.number - saved <= 256` 并对 hash=0 的情况拒绝开奖，但根本解决仍需 VRF。

## 检测与防御

- 审计：搜索“存储 block.number → 后续 blockhash(saved)”模式；检查 `block.number - saved` 窗口校验；检查 `blockhash(...) == 0` 分支是否会退化结果。
- 防御：不把区块字段当随机源；改用 VRF/commit-reveal；对过期区块拒绝结算；限制开奖时间窗。
