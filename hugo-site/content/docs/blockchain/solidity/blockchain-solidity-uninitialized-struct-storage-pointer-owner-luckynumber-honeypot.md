---
id: blockchain-solidity-uninitialized-struct-storage-pointer-owner-luckynumber-honeypot
title: Solidity 0.4.x 结构体局部变量未初始化 storage 指针从 slot0 起覆写状态变量：owner 调 forceReseed 把抽奖 LuckyNumber 改成 7 令中奖条件恒假（蜜罐合约）
type: scenario
domain: blockchain
path: blockchain/solidity
technique: uninitialized-struct-storage-pointer-state-overwrite
tags:
- blockchain
- solidity
- ethereum
- storage-pointer
- uninitialized-pointer
- state-overwrite
- honeypot
- access-control
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1360
  verified_at: '2026-12-17T12:52:10+08:00'
  notes: 已对照原文合约源码与 Remix 截图核对：OpenAddressLottery 状态变量槽位(owner/secretSeed/lastReseed/LuckyNumber/winner)、forceReseed 的 SeedComponents s 未初始化 storage 指针写 slot0-3、LuckyNumber 1→7、luckyNumberOfAddress 仅 0/1 恒不中奖、kill/selfdestruct 与 test 合约 change() 后 addr=1/b=2/c=3/d=0x0000 均与原文及截图一致；原文未写受影响版本（仅 pragma ^0.4.19），未设 affected_versions 正确；--force 理由成立（既有卡为 BelluminarBank 攻击者提权链，本卡为 owner 特权蜜罐篡改场景）；无 URL/来源。
url: /docs/blockchain/solidity/blockchain-solidity-uninitialized-struct-storage-pointer-owner-luckynumber-honeypot/
draft: false
kb_aliases:
- 结构体未初始化 storage 指针覆写状态变量
- forceReseed 篡改 LuckyNumber
- OpenAddressLottery 蜜罐合约
- Solidity 0.4 未初始化 struct 指针 slot0
- SeedComponents s 覆盖 owner secretSeed LuckyNumber
---

## 一句话结论

Solidity 0.4.x 函数内声明的结构体局部变量（`SeedComponents s;`）不带 `memory` 时就是未初始化的 storage 指针，默认指向 slot 0，对成员的赋值从 slot 0 起按顺序覆写合约状态变量。抽奖合约 OpenAddressLottery 的 onlyOwner 函数 `forceReseed()` 正是这样把 slot0–3 的 owner/secretSeed/lastReseed/LuckyNumber 依次改写，`LuckyNumber` 从 1 变成 `tx.gasprice * 7`（原文实验里为 7）；此后 `luckyNumberOfAddress()` 只返回 0 或 1，永远不等于 `LuckyNumber`，所有参与者都不可能中奖，owner 再调 `kill()`（selfdestruct）取走合约全部 ETH。

## 原理

- Solidity 0.4.x 中，局部结构体变量默认是 `storage` 引用且未初始化就指向 slot 0（0.5.0 起才要求显式 data location，否则编译报错）。对它成员赋值等于从 slot 0 起按成员顺序 `sstore`。
- OpenAddressLottery 状态变量按声明顺序为：slot0 `owner`(address)、slot1 `secretSeed`(uint)、slot2 `lastReseed`(uint)、slot3 `LuckyNumber`(uint=1)、slot4 `winner` mapping。
- `forceReseed()`（`require(msg.sender==owner)`）里的 `SeedComponents s;` 没有 `memory`，四个成员依次写到：
  - `s.component1 = uint(msg.sender)` → slot0（owner，只有 owner 能进，写入自身地址，owner 基本不变）；
  - `s.component2 = uint256(block.blockhash(block.number - 1))` → slot1（secretSeed）；
  - `s.component3 = block.difficulty * (uint)(block.coinbase)` → slot2（lastReseed）；
  - `s.component4 = tx.gasprice * 7` → slot3（LuckyNumber），原文 Remix 实验里调用一次后 `LuckyNumber` 从 1 变为 7。
- 末尾的 `reseed(s)` 以 memory 参数接收结构体拷贝，再用成员值重新计算 secretSeed 并写回 slot1、把 `lastReseed` 写回 block.number（slot2）；但 slot3 的 `LuckyNumber` 已被写成 `tx.gasprice * 7` 并保留下来（原文实验读数为 7）。
- 中奖判定：`participate()` 要求 `msg.value >= 0.1 ether` 且 `winner[msg.sender] == false`，然后 `if (luckyNumberOfAddress(msg.sender) == LuckyNumber)` 才转账 1.9 倍；而 `luckyNumberOfAddress` 是 `uint(keccak256(uint(addr), secretSeed)[0]) % 2`，只可能是 0 或 1。`LuckyNumber` 被改成任何非 0/1 的值（如 7）后条件恒假，投入的 ETH 全部滞留合约；owner 调 `kill()`（`require(msg.sender==owner); selfdestruct(msg.sender)`）即可拿走全部余额。
- 同一根因的极简复现：状态变量 `addr/b/c/d` 分别位于 slot0–3，public 函数 `change()` 里 `Seed s; s.component1..4 = 1..4;` 之后，`addr` 从 0xa 变成 1、`b` 从 555 变成 2、`c` 从 666 变成 3、`d`（bytes "abcd"）被写成 0x0000 —— 不碰任何状态变量名就改写了全部前四个槽位。

## 触发条件

- 合约由 Solidity 0.4.x 编译（如 `pragma solidity ^0.4.19` / `^0.4.24`），函数里存在「声明 struct 局部变量 → 未赋值为某状态变量的引用 → 直接给成员赋值」的写法；
- 能调用该函数的账户（owner 限制的 `forceReseed` 只有 owner 可调；若同类写法放在 public 函数里则任何人可调）；
- 结构体成员槽位与关键状态变量（owner、中奖值、锁定标志等）按声明顺序重叠。

## 利用步骤

1. 源码审计：在 0.4.x 合约中搜结构体局部变量声明（`XXX s;`）后直接 `s.member = ...` 的路径，按状态变量声明顺序数 slot，确认覆盖了哪些状态变量。
2. 本例 `forceReseed()` 的覆盖顺序：slot0 owner、slot1 secretSeed、slot2 lastReseed、slot3 LuckyNumber。
3. owner 调一次 `forceReseed()`：`LuckyNumber` 变成 `tx.gasprice * 7`（原文实验为 7）；可读 `eth_getStorageAt(contract, 0x3)` 确认（1 → 7）。
4. 之后任何人调 `participate()` 或直接转账（fallback 会转调 participate）：`luckyNumberOfAddress(msg.sender) ∈ {0,1}` 恒不等于 `LuckyNumber`，中奖分支永不执行，`winner` 也永远保持 false。
5. owner 调 `kill()` → `selfdestruct(msg.sender)`，拿走合约里所有参与者的 ETH。（若未初始化 struct 出现在 public 函数里，则任意调用者可覆写 slot0 起的变量，比如直接把 owner 改成自己实现提权。）

## PoC

```text
# 1) 调用前读 slot3 = LuckyNumber
eth_getStorageAt(<OpenAddressLottery>, 0x3)  => 0x...01

# 2) owner 调用 forceReseed()（Remix 中 tx.gasprice 使 component4 = 7）
#    s.component1..4 依次写入 slot0..3: owner, secretSeed, lastReseed, LuckyNumber
eth_getStorageAt(<OpenAddressLottery>, 0x3)  => 0x...07

# 3) 此后 participate() 中 luckyNumberOfAddress(msg.sender) % 2 ∈ {0,1} != 7
#    → 任何参与者都不中奖，0.1 ether 以上投入留在合约

# 4) owner 调 kill() → selfdestruct(owner)，余额全部归 owner
```

极简复现（`test` 合约）：`change()` 后 `addr=1`、`b=2`、`c=3`、`d=0x0000`，对应 slot0–3 被结构体 4 个 uint256 成员按顺序覆写。

## 变体与关联

- 同根因更完整的利用链（public 函数未初始化 storage 指针覆盖数组长度/head/owner → 提权 + 整数溢出 + selfdestruct 注资 + confiscate 清空余额）：`blockchain-solidity-uninitialized-storage-pointer-slot0-overwrite`。
- 未初始化 storage 指针指向 slot0 覆写数组长度后可配合任意下标写全存储，见 `blockchain-solidity-array-length-underflow-arbitrary-storage-owner`。
- 蜜罐/骗局类合约识别（另一类：隐藏内部交易改哈希）：`blockchain-solidity-evm-guess-honeypot-detection`。
- 同文另一例 CryptoRoulette 蜜罐：`shuffle()` 的 `secretNumber = uint8(sha3(now, block.blockhash(block.number-1))) % 20 + 1`（1~20），而 `play(number)` 的 `require` 只允许 `number <= 10`（猜中上限 50%），且 `kill()` 在 `now > lastPlayed + 1 days` 后允许 owner `suicide(msg.sender)` 拿走全部余额。
- 链上读取 private 变量（`secretSeed`）见 `blockchain-solidity-private-state-storage-read`。

## 检测与防御

- 升级 Solidity >= 0.5.0，或给结构体局部变量显式加 `memory`；审查所有 `storage` 局部变量必须先赋值为具体状态变量引用再写成员。
- 状态变量与用户/owner 可写结构体分离布局；中奖值、阈值等关键变量不要与可写 struct 槽位相邻。
- 监控：owner 权限函数执行后的 storage 槽异常变化（LuckyNumber≠1）、异常 `selfdestruct` 调用；对「押注后只进不出」的抽奖合约直接审计 `forceReseed/kill` 类 owner 特权函数。
