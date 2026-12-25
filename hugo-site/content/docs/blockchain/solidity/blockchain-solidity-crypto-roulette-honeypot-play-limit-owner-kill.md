---
id: blockchain-solidity-crypto-roulette-honeypot-play-limit-owner-kill
title: 抽奖类蜜罐合约识别：play 猜数上限 10 而 shuffle 的 secretNumber 为 1~20（猜中至多 50%），owner 在 lastPlayed 一天后可 kill() 自杀取走全部余额（CryptoRoulette）
type: scenario
domain: blockchain
path: blockchain/solidity
technique: gambling-honeypot-identification
tags:
- blockchain
- solidity
- ethereum
- honeypot
- scam
- randomness
- access-control
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1360
  verified_at: '2026-12-17T12:52:13+08:00'
  notes: 已对照原文 CryptoRoulette 源码与 Remix 截图核对：shuffle 的 %20+1（1~20）、play 的 require number<=10、kill 的 now>lastPlayed+1 days 后 suicide、各状态变量槽位与原文一致；卡内『Game game 未初始化 storage 指针覆写 slot0/slot1 致永不中奖』为按同文 0.4.x 语义补充的分析并已标注原文未指出；无 CVE/版本，未设 affected_versions 正确；无 URL/来源。
url: /docs/blockchain/solidity/blockchain-solidity-crypto-roulette-honeypot-play-limit-owner-kill/
draft: false
kb_aliases:
- CryptoRoulette 蜜罐
- 抽奖合约骗局识别
- 赌博合约 owner kill 自杀
- 猜数赢奖池 入参范围受限
- 蜜罐合约 play require number 限制
---

## 一句话结论

CryptoRoulette 这类「猜数字赢奖池」合约两头收口：`shuffle()` 用 `uint8(sha3(now, block.blockhash(block.number-1))) % 20 + 1` 生成 1~20 的 `secretNumber`，而 `play(uint256 number)` 的 `require(msg.value >= betPrice && number <= 10)` 把玩家可猜范围砍到 0~10（猜中概率至多 50%）；且每次 `play` 后 `lastPlayed = now`，超过 1 天无人中奖 owner 即可调 `kill()` 执行 `suicide(msg.sender)`，把玩家下注留在合约里的全部 ETH 转走——看到「入参受限随机数 + owner 延时自杀」组合应判定为蜜罐/庄家占优合约，不要下注。

## 原理

- 状态变量按声明顺序：slot0 `secretNumber`(private)、slot1 `lastPlayed`、slot2 `betPrice`(0.1 ether)、slot3 `ownerAddr`、slot4 `gamesPlayed`。
- 结果域：`shuffle()` 里 `secretNumber = uint8(sha3(now, block.blockhash(block.number-1))) % 20 + 1` → 取值 1~20（原文按 `% 20` 说范围 0~19）。
- 入参域：`play(uint256 number) payable` 的 `require(msg.value >= betPrice && number <= 10)` → 玩家只能传 0~10；与 secretNumber 的交集只有 1~10，猜中概率 ≤ 10/20 = 50%。猜中才 `msg.sender.transfer(this.balance)`，猜不中 0.1 ether 留在合约。
- 退出通道归 owner：`kill()` 需 `msg.sender == ownerAddr && now > lastPlayed + 1 days` 后 `suicide(msg.sender)`；每次 `play` 都会 `lastPlayed = now`，所以玩家下注输钱、合约安静一天后 owner 即可 selfdestruct 取走合约余额（包含所有输家的下注）。
- 叠加缺陷（按同文演示的 Solidity 0.4.x 语义）：`play()` 内 `Game game;` 是未初始化 storage 指针（指向 slot0），`game.player = msg.sender`、`game.number = number` 会先把 slot0 `secretNumber` 覆写为 msg.sender 地址值、slot1 `lastPlayed` 覆写为 number；随后 `if (number == secretNumber)` 实际永远不成立（原文未指出此点）。也就是说按源码分析该合约不可能中奖。
- 随机源本身也可被左右：`sha3(now, blockhash(block.number-1))` 由链上可读量/矿工可影响的量决定（原文未展开）。

## 触发条件

- 能拿到合约源码（Etherscan 已验证或反编译）；
- `shuffle()` 用 blockhash/now 等链上可读值生成 secretNumber（范围可见）；
- `play()` 的 `require` 把入参限制在 secretNumber 实际取值范围的严格子集（本例 `number <= 10` vs 1~20）；
- 存在 owner 特权的 `kill()`/`suicide` 函数且带 `now > lastPlayed + X days` 时间锁；
- 合约余额里已累积其他玩家下注的 ETH。

## 利用步骤

（本场景为识破/规避型，无攻击 PoC）识别步骤：

1. 读 `shuffle()`：确认 `secretNumber` 生成式与取值范围（`% 20 + 1` → 1~20）。
2. 读 `play()` 的 `require`：`number <= 10` 把入参砍半 → 中奖率 ≤ 50%，不是公平抽奖。
3. 找 owner 特权函数：`kill()` 的 `msg.sender == ownerAddr && now > lastPlayed + 1 days` → `suicide(msg.sender)`；每次 `play` 刷新 `lastPlayed`。
4. 看 `play()` 内局部结构体（`Game game;`）是否未初始化 storage 指针、是否覆写 slot0/slot1。
5. 结论：庄家占优的蜜罐合约，不下注（或提示他人）。

## PoC

无 PoC（纯源码审查，无利用代码）。

```text
# 只读确认 public 状态
cast call <CryptoRoulette> "ownerAddr()(address)" --rpc-url <RPC>
cast call <CryptoRoulette> "lastPlayed()(uint256)" --rpc-url <RPC>
# 源码确认：
#   secretNumber = uint8(sha3(now, block.blockhash(block.number-1))) % 20 + 1
#   require(msg.value >= betPrice && number <= 10);
#   if (msg.sender == ownerAddr && now > lastPlayed + 1 days) suicide(msg.sender);
```

## 变体与关联

- 同文另一例（Solidity 未初始化结构体 storage 指针 + owner 调 forceReseed 改 LuckyNumber 让中奖条件恒假）：`blockchain-solidity-uninitialized-struct-storage-pointer-owner-luckynumber-honeypot`。
- 另一类蜜罐识别（隐藏内部调用 + 抢跑改哈希 + 读 storage 比对）：`blockchain-solidity-evm-guess-honeypot-detection`。
- 链上随机数可预测：`blockchain-solidity-blockhash-prev-block-randomness-predict`、`blockchain-solidity-blockhash-current-block-zero-misuse`。
- 未初始化 storage 指针根因：`blockchain-solidity-uninitialized-storage-pointer-slot0-overwrite`。

## 检测与防御

- 交互前审计：对比 `shuffle()` 结果值域与 `play()` 入参上限；搜 owner/onlyOwner 的 `kill`/`suicide`/提款函数及时间锁；确认奖池是否可被 owner 撤回。
- 不向陌生“高奖池/稳赚”抽奖合约转入超出可承受损失的 ETH。
- 合约开发者：不要用 `blockhash/now` 当随机数（改用 VRF 等）；去掉 owner 自杀取款权；中奖判定范围与随机数范围保持一致。
