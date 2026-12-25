---
id: blockchain-solidity-array-length-underflow-minus-one-global-tx-storage-alias-execute
title: Solidity 钱包合约：transactions.length==0 时 length-- 下溢为 -1 令任意 id 通过边界检查，叠加 submitTransaction 先写全局 tx 再校验 owner 且不清空、storage 重叠，executeTransaction 借索引别名执行偷渡的任意调用
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-array-length-minus-one-global-tx-storage-alias-execute
tags:
- solidity
- evm
- integer-underflow
- storage-layout
- dynamic-array
- access-control
- storage-collision
- multisig
- blockchain
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1449
  verified_at: '2026-12-21T02:14:30+08:00'
  notes: 已对照原文 BlockChain 题文字与 geth PoC 核对：deleteTransaction 判断 transactions.length>=0 后 length--（length==0 时变 -1）、submitTransaction 先写全局 tx 再校验 owner 且不清空、transactions 与 tx 同在 storage 致 transactions[id] 可取到 tx、executeTransaction 以预计算 id 执行 token.transfer，均与原文一致；原文 PoC 的 id（0xffff...f 与 0xf5bc84...06a8）与卡一致，submitTransaction 目标/攻击者地址在卡中占位；原文未给 Solidity/编译器版本；dedup 复核：同根因卡 blockchain-solidity-array-length-underflow-arbitrary-storage-owner（0.8587 related）是 codex/revise 任意槽写改 owner，另有 transfer-underflow 0.88、evilreflex 0.8894、parity-multisig 0.88、receive-fallback 0.8963 等均不同链，--force 与 dedup_review 成立；未本地复现。
url: /docs/blockchain/solidity/blockchain-solidity-array-length-underflow-minus-one-global-tx-storage-alias-execute/
draft: false
kb_aliases:
- transactions.length-- 下溢 -1
- 动态数组索引与全局变量 storage 重叠
- 先赋值后鉴权 storage 残留
- executeTransaction 任意 id
- 多签钱包 storage 别名
- length==-1 任意索引
---

## 一句话结论

钱包合约 `deleteTransaction(id)` 先判 `transactions.length >= 0`（恒真）再 `transactions.length--`，长度 0 时下溢成 -1（2^256-1），令 `executeTransaction(id)` 的边界检查对任意 id 通过；同时 `submitTransaction` 在校验 owner 之前就把传入交易写入 storage 全局变量 `tx`，非 owner 退出时不清空。由于 `transactions[id]` 的槽位（keccak256(数组槽)+id）可以与 `tx` 的槽位在 storage 中重叠，攻击者构造 id 让 `transactions[id]` 命中 `tx`，就能让 `executeTransaction` 执行「偷渡」进 `tx` 的任意调用（如 token 合约的 `transfer`），实现越权转账。

## 原理

- **漏洞 1：数组长度下溢**：Solidity 0.4/0.5 的 uint 运算不检查溢出；`require(transactions.length >= 0)` 对 uint 恒真，随后 `transactions.length--`。当 length==0 时变为 2^256-1。此后 `executeTransaction(id)` 里的 `id < transactions.length` 对所有 id 成立，`transactions[id]` 可指向任意槽（不是只能指前几个元素）。
- **漏洞 2：先写 storage 后鉴权且不清空**：`submitTransaction` 先把 incoming transaction 赋给 storage 全局变量 `tx`，再判断调用者是否 owner；非 owner 直接 return，`tx` 里留下了攻击者可控的 transaction。
- **漏洞 3：storage 别名**：动态数组 `transactions` 的元素存在 `keccak256(array_slot) + id`；全局 `tx` 结构体在某个固定槽。取 `id = tx_slot - keccak256(array_slot) (mod 2^256)`，`transactions[id]` 读到的就是 `tx` 的内容。
- **组合**：先用任意 id 触发 `deleteTransaction` 下溢；再 `submitTransaction(token 合约地址, data=transfer(attacker, amount))` 把「向 token 合约调用 transfer」写进 `tx`（非 owner 也无妨，tx 已写入）；最后 `executeTransaction(计算出的 id)` 读 `transactions[id]` 即读到该 tx 并执行它 → token 转账成功。原文 PoC 中 executeTransaction 的 id 是预计算的 32 字节值，正是该槽位差。
- **边界检查的层**：删除接口对「普通用户可调用」开放（原文：普通用户可调用对应 id 的 transaction、可删除 owner 添加的 transaction），`executeTransaction` 也不校验 owner——若任一环节有 owner 限制则链断。

## 触发条件

- 合约以 Solidity <0.8（无溢出检查）编译，存在「length 为 0 时仍可 `length--`」的公开函数。
- 存在任意用户可调用的「把传入交易写入 storage 全局/状态变量」的函数，且鉴权在赋值之后、失败不清空。
- 存在按用户 id 读取 `transactions[id]` 并执行的函数，无 owner 限制。
- 能拿到合约地址/ABI（链上历史交易可枚举）。

## 利用步骤

1. 遍历链上区块交易回执，取部署出的 wallet 合约与 token 合约地址；载入两者 ABI。
2. 用普通账户调用 `deleteTransaction(0xffff...ffff)`（此时 transactions.length 为 0）→ `length--` 下溢成 2^256-1。
3. 调用 `submitTransaction(tokenAddr, 0, false, calldata)`，其中 calldata 为 ERC20 `transfer(attacker, amount)`（`0xa9059cbb` + 参数）——因非 owner 被拒，但 `tx` 已写入 storage。
4. 调用 `executeTransaction(<id>)`，`<id> = tx_slot - keccak256(array_slot) mod 2^256`，函数经 `transactions[id]` 取到 `tx` 并执行 `token.transfer`。
5. 监听钱包合约的 Message 事件或查 token 余额确认资金/flag 到手。

## PoC

```javascript
// geth console 节选（ID 为原文 PoC 值；实际需按合约 storage 布局计算）
// 1) length==0 时删除一个不存在的 id，触发 length-- 下溢
walletInstanse.deleteTransaction(
    "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    {gas: '3000000'});

// 2) 非 owner 提交：tx 被写入 storage 后因 owner 校验失败而返回（未清空）
walletInstanse.submitTransaction(
    tokenAddr, 0, false,
    "0xa9059cbb000000000000000000000000<attacker>00000000000000000000000000000000000000000000000000000000000f4711",
    {gas: '3000000'});

// 3) 用 tx_slot - keccak256(array_slot) 的 id 调 executeTransaction，执行 tx 里的 transfer
walletInstanse.executeTransaction(
    "0xf5bc84c9aadd2755ca7f2e959df1e40ded1650daadeffdc272741b3a7c4306a8",
    {gas: '3000000'});
```

## 变体与关联

- 同根因卡：[[blockchain-solidity-array-length-underflow-arbitrary-storage-owner]]（同是 Solidity <0.6 的 `length--` 下溢→任意槽可写，但那条用 `revise(i, content)` 直接写 slot0 改 owner；本卡是下溢 -1 后利用「动态数组元素槽位 = keccak256(基槽)+id」与全局 `tx` 结构体重叠，靠 executeTransaction 执行 tx 里的调用，触发与利用路径不同）。
- 相关：[[blockchain-solidity-uninitialized-storage-pointer-slot0-overwrite]]（storage 指针/槽位类）；[[blockchain-solidity-storage-slot-owner-confusion-multiplier-mint]]（storage 槽权限混淆）。
- 边界：`transactions.length` 若加了 `require(length > 0)`、或 submitTransaction 先校验 owner 再赋值/失败时清空 tx，该链断裂。

## 检测与防御

- 用 Solidity >=0.8 或 SafeMath，所有 `length--` 前 `require(length > 0)`。
- 鉴权先于任何状态写入；失败路径重置状态（或用局部变量/内存结构，不写 storage 全局临时量）。
- 对 delete/execute 等操作加 owner/权限控制；审计 storage 布局，避免可变长度数组与关键状态变量槽位混杂。
- 检测：链上出现 `length` 为 0 时调用删除、后续同区块/邻近区块对 executeTransaction 使用超大或非常规 id。
