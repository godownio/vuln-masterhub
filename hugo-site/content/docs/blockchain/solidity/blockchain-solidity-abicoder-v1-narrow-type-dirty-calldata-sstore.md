---
id: blockchain-solidity-abicoder-v1-narrow-type-dirty-calldata-sstore
title: pragma abicoder v1 关闭 uint8 等窄类型 ABI 校验：脏高位 calldata 经内联汇编 sstore 越界写入提现比例
type: scenario
domain: blockchain
path: blockchain/solidity
technique: abicoder-v1-dirty-calldata-narrow-type-sstore
tags:
- blockchain
- solidity
- abi-encoder
- assembly
- calldata
- storage
- compiler
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1065
  verified_at: '2026-12-11T13:07:13+08:00'
  notes: 已对照原文0x07全文核对：changeWithdrawRate形参uint8但汇编sstore(withdrawRate.slot,calldataload(4))整字写入，abicoder v2默认校验高位而升级实现加pragma abicoder v1后脏calldata直通，withdrawRate可置极大值取走全部ETH；已将PoC伪pragma修正为可编译的^0.8.0
url: /docs/blockchain/solidity/blockchain-solidity-abicoder-v1-narrow-type-dirty-calldata-sstore/
draft: false
kb_aliases:
- Restricted Proxy
- abicoder v1 绕过
- calldataload(4) sstore
- uint8 参数脏字节
- ABI encoder 校验绕过
- withdrawRate 绕过
---

## 一句话结论

函数形参声明为 `uint8` 但实现用内联汇编 `sstore(withdrawRate.slot, calldataload(4))` 把 calldata 第一个参数整 32 字节写入存储；默认 `abicoder v2` 会在 ABI 层校验/清理窄类型高位，而把（升级后的）实现改为 `pragma abicoder v1;` 后该校验消失，攻击者用带脏高位的 calldata 调用即可把 slot 写成任意 256 位值（如极大数），绕过“提现比例上限”取走合约全部 ETH。

## 原理

- **abicoder v2 的清洗**：对 `uint8`、`address`、`bool` 等窄类型，Solidity 0.8 默认 ABI encoder v2 会在解码时检查/清除高位（revert 或掩码），因此正常 ABI 调用传入超范围值会被拒绝，函数体内的 `calldataload(4)` 通常只能拿到合法的 0–255。
- **abicoder v1 不校验**：`pragma abicoder v1;` 使用旧编码器，不对窄类型参数做 range check；调用者直接构造超过 1 字节的脏值，函数照样进入，`calldataload(4)` 读到的是完整的 32 字节。
- **汇编绕过类型系统**：`sstore(withdrawRate.slot, calldataload(4))` 不会按 `uint8` 截断，而是把整个字写入 slot；于是 `withdrawRate`（本应 0–255 的比例）可被设为接近 `2^256-1`。
- **升级场景**：题目要求“只升级一次、不改函数/继承/存储布局/Solidity 版本”，但允许在源码顶部加 `pragma abicoder v1;` 重新编译实现——函数签名、选择器、槽位都不变，只有 ABI 解码行为变了，从而在合法升级框架内引入脏 calldata 入口。
- **通用性**：任何“依赖 ABI encoder 做输入校验 + 汇编直接读 calldata/写 storage”的组合都存在该风险；age 前的合约（0.8 之前默认 v1）或手工拼 calldata 的调用方也常见。

## 触发条件

- 函数用汇编从 calldata 直接读取窄类型参数并写入存储（不经过 Solidity 变量截断）。
- 实现合约以 `abicoder v1`（或旧版本编译器）编译，或存在其他绕过 ABI 校验的调用路径（assembly `call`、代理透传）。
- 该存储槽控制资产阈值/提现比例/权限等敏感逻辑。

## 利用步骤

1. 审计目标合约：找 `assembly { sstore(slot, calldataload(...)) }` 形式、形参为 `uint8/address/bool` 的函数。
2. 确认实现是否可用 `pragma abicoder v1;` 重新编译（升级型合约）或目标本身即 v1/旧版本。
3. 构造脏 calldata：selector + 32 字节参数（高位填 `0xff...` 或目标大数），例如 `changeWithdrawRate(0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)`。
4. 升级到 v1 实现后发送该原始 calldata（`eth_sendTransaction`/cast/自写汇编调用均可），把比例槽写成极大值。
5. 调用提现函数取走全部余额。

## PoC

```solidity
// 升级后的实现只多了 abicoder v1，函数体不变
pragma solidity ^0.8.0;
pragma abicoder v1;

function changeWithdrawRate(uint8) external {
    assembly {
        sstore(withdrawRate.slot, calldataload(4))  // 不按 uint8 截断
    }
}
```

```text
# 原始 calldata（selector 后跟 32 字节脏值）
0x<selector>ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
# 效果：withdrawRate = 2^256-1，随后 withdraw 取走全部 ETH
```

## 变体与关联

- 窄类型变体：`address`（高 12 字节脏位）、`bool`（非 0/1）、`int8/uint16` 等；只要汇编按键/按字节直接读 calldata 且未自己掩码，都可能被绕过。
- 入口变体：`delegatecall`/代理透传时上游合约已做 ABI 校验、下游实现用 v1 或在汇编里读原始 calldata；或通过自写合约用 `assembly { call(...) }` 直接拼 calldata。
- 关联：[[blockchain-solidity-assembly-return-early-termination-optimizer-storage-write-removal]]（内联汇编与优化器改变语义的另一例）、[[blockchain-solidity-private-state-storage-read]]（存储布局读写基础）。
- 边界：函数体内使用 Solidity 变量（如 `uint8 v`）而非直接 `calldataload`，则编译器会截断；实现保持 abicoder v2 时 ABI 层会拒绝脏值；0.8 之前默认 v1 的合约更容易触发。

## 检测与防御

- 汇编读取参数时自行掩码：`and(calldataload(4), 0xff)`；不要把“ABI 会校验”当安全边界。
- 保持 abicoder v2 编译；升级流程对实现源码做 diff，拒绝改变 ABI 编码行为（如新增 `pragma abicoder v1`）的实现。
- 对提现比例/阈值等关键槽位使用结构化的最小权限逻辑，并在运行时断言取值范围。
- 检测：交易 calldata 中窄类型参数高位非零；实现合约源码/字节码与已审计版本仅编译器 pragma 不同。
