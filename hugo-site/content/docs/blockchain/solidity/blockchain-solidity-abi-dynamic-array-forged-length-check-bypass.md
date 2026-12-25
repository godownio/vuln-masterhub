---
id: blockchain-solidity-abi-dynamic-array-forged-length-check-bypass
title: ABI 动态数组长度字段伪造：只校验 length 的门槛可用超大长度通过而无需真实元素数据
type: scenario
domain: blockchain
path: blockchain/solidity
technique: abi-dynamic-array-forged-length-gate-bypass
tags:
- blockchain
- solidity
- evm
- abi-encoding
- calldata
- array-length
- access-control
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1214
  verified_at: '2026-12-14T04:56:15+08:00'
  notes: 已对照原文 Alien Codex 关卡核对：selector 0x1d3d4c0b、offset 0x20、length 0x1000...0001（2^252+1）裸 calldata 绕过 make_contact 长度门槛，随后 contact() 变 true 与原文一致；与既有 array-length-underflow 卡为同关卡不同机制，互引正确；dedup new。
url: /docs/blockchain/solidity/blockchain-solidity-abi-dynamic-array-forged-length-check-bypass/
draft: false
kb_aliases:
- 伪造 ABI 数组长度
- 动态数组 length 绕过
- 只校验 length 的守卫绕过
- 裸 calldata 构造超大数组
- make_contact 长度检查绕过
---

## 一句话结论

当合约用动态数组的 `length` 作为门槛（如 `assert(arr.length > 2**200)`）却不实际访问元素时，攻击者可以直接发送原始 calldata：函数选择器 + 指向参数的 offset + 一个超大的 length 字段，不附带任何元素数据，长度检查即通过；ABI 编码器不会生成这种畸形数组，必须用 `sendTransaction({data})` 手工构造。

## 原理

- **ABI 动态数组编码**：外部函数的动态数组参数在 calldata 中编码为「offset → (length, element0, element1, …)」，其中 length 是调用者完全可控的 32 字节字段。Solidity 解码参数时按该字段构造数组视图。
- **只读 length 的检查可被欺骗**：`assert(_firstContactMessage.length > 2**200)` 只读取 length 字段，不要求后续元素真实存在；传入远超 2^200 的 length（原文用 `0x1000…0001`，即 2^252+1）即满足条件，函数体随后只执行 `contact = true`，从未触碰元素。
- **为什么 ABI 编码器做不到**：web3/ethers 的 ABI 编码器按真实数组内容生成 calldata，不会产出"声明长度远大于实际数据"的非法编码；必须绕过编码器，用 `sendTransaction({from, data: selector + offset + length})` 直接发原始交易。
- **为什么函数必须不访问元素**：若函数随后遍历/读取元素，EVM 对 calldata 越界读取返回 0，Solidity 不同版本的 ABI 解码器也可能在校验数据区间时 revert；该技巧适用于"只把 length 当门槛"的守卫型函数。
- **典型形态**：此类门槛常被用作"必须先完成某个初始化/联络动作"的开关（如置 `contact = true` 解锁后续函数），一旦通过，后续 `retract`/`revise` 等危险操作即可调用。

## 触发条件

- 目标函数把动态数组（`bytes32[]`、`bytes`、`uint[]` 等）的 `length` 作为权限/状态门槛，且函数体不访问元素。
- 攻击者能发送带任意 data 的交易（web3/ethers/钱包 console）。
- 目标 Solidity 版本对该畸形编码的 length 检查不做 calldata 区间校验（0.4.x/0.5.x 常见；新版本 ABI 解码行为需实测）。

## 利用步骤

1. 计算函数选择器：`web3.sha3("make_contact(bytes32[])").slice(0,10)`（原文得 `0x1d3d4c0b`）。
2. 构造参数区：第一个 32 字节为 offset `0x…20`（参数区从第 4 字节后开始）；第二个 32 字节为伪造的超大 length（如 `0x1000…0001`）。
3. 拼接 `selector + offset + length`，用 `contract.sendTransaction({data})` 发送，不附带元素数据。
4. 读取目标状态确认门槛已通过（如 `await contract.contact()` 变为 true）。
5. 继续调用被解锁的危险函数（本例为数组长度自减与按索引写，配合既有下溢卡完成任意槽写）。

## PoC

```javascript
sig   = web3.sha3("make_contact(bytes32[])").slice(0, 10); // "0x1d3d4c0b"
data1 = "0000000000000000000000000000000000000000000000000000000000000020"; // offset
data2 = "1000000000000000000000000000000000000000000000000000000000000001"; // 伪造的超大 length
contract.sendTransaction({data: sig + data1 + data2});
// await contract.contact() -> true
```

## 变体与关联

- **变体**：`require(arr.length == N)` 可伪造精确长度；`bytes`/`string` 参数同理；若函数只读 `length` 后进入分支，无需任何元素数据。
- **关联卡**：[[blockchain-solidity-array-length-underflow-arbitrary-storage-owner]]（同一关卡的下溢+任意槽写部分，本卡是其前置门槛绕过，机制独立）；[[blockchain-solidity-abicoder-v1-narrow-type-dirty-calldata-sstore]]（同为裸 calldata 畸形编码绕过 ABI 假设）。
- **边界**：若函数在长度检查后访问元素，畸形编码可能读到 0 或被新版本解码器拒绝，需要按目标版本实测；原文在 0.4.24 合约上验证通过。

## 检测与防御

- **设计**：不要用"数组长度"作为权限/初始化门槛；需要真实数据时校验 calldata 总长度 `>= offset + 32 + length * 32`，或改用固定大小参数、链下签名/状态变量。
- **编译器/框架**：升级到 ABI 解码器会校验 calldata 区间的版本；对外部调用参数做显式边界检查。
- **监控**：链上出现"声明的动态数组长度极大但 calldata 极短"的交易可作为异常特征；对 `sendTransaction` 裸 data 交互与合约正常 ABI 编码的差异做比对。
