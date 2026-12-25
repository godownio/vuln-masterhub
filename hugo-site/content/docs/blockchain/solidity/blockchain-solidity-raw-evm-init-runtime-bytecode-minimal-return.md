---
id: blockchain-solidity-raw-evm-init-runtime-bytecode-minimal-return
title: 手写极简 EVM 字节码：CODECOPY+RETURN 部署仅 10 opcode 的 runtime 返回固定值
type: scenario
domain: blockchain
path: blockchain/solidity
technique: raw-evm-init-runtime-bytecode-minimal-return
tags:
- blockchain
- evm
- bytecode
- opcode
- solidity
- deployment
- ctf
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1214
  verified_at: '2026-12-14T04:56:10+08:00'
  notes: 已对照原文 MagicNumber 关卡核对：bytecode 0x600a600c600039600a6000f3602A60805260206080f3（init 12B + runtime 10B）、sendTransaction 部署、setSolver 登记与原文一致；dedup related 为在线反编译卡，方向相反。
url: /docs/blockchain/solidity/blockchain-solidity-raw-evm-init-runtime-bytecode-minimal-return/
draft: false
kb_aliases:
- 手写 EVM 字节码
- 原始字节码部署合约
- CODECOPY 部署 runtime
- 极简 runtime 合约
- 10 opcode 合约
- sendTransaction 部署字节码
---

## 一句话结论

当场景要求提交一个"代码极小（≤10 opcodes）"或行为完全确定的合约时，不必用 Solidity 编译器：手写 init code 用 `CODECOPY` 把内嵌 runtime 拷入内存并 `RETURN` 完成部署，runtime 用 `PUSH1 0x2A; PUSH1 0x80; MSTORE; PUSH1 0x20; PUSH1 0x80; RETURN` 返回 32 字节值 42；最后用 `web3.eth.sendTransaction({from, data: bytecode})` 直接发部署交易，从回执取合约地址。

## 原理

- **EVM 部署交易的语义**：`to` 为空的交易，其 `data` 就是 init code；init code 在 EVM 中执行，执行结束时 `RETURN(offset, size)` 指定的内存字节成为新合约的 runtime code，交易回执的 `contractAddress` 即新地址。
- **init code 结构**：`PUSH1 0x0a`（runtime 长度 10）→ `PUSH1 0x0c`（runtime 在 data 中的偏移 12）→ `PUSH1 0x00`（目标内存偏移）→ `CODECOPY`（把自身 code 第 12 字节起的 10 字节拷到内存 0）→ `PUSH1 0x0a` → `PUSH1 0x00` → `RETURN`（返回内存 [0,10) 作为 runtime）。对应字节 `600a600c600039600a6000f3`。
- **runtime 结构**：`PUSH1 0x2A`（值 42）→ `PUSH1 0x80`（内存位置 0x80）→ `MSTORE`（在该处写入 32 字节 word）→ `PUSH1 0x20`（返回长度 32）→ `PUSH1 0x80`（返回偏移）→ `RETURN`。对应字节 `602A60805260206080f3`，共 10 字节。
- **为什么成立**：EVM 不区分代码来自编译器还是手写；runtime 大小只受 EIP-170（24576 字节）上限约束，10 字节完全合法。任何对该合约的调用（无 calldata 分发逻辑）都直接返回 32 字节 0x…2A，天然满足"只回答一个固定值"的检查。
- **为什么需要手写**：Solidity 编译产物包含函数选择器分发、编译器元数据等，runtime 远超 10 字节且返回值依赖函数签名；此类"代码大小/操作码数量"限制只能靠手工汇编或 `--strict-assembly` 级别的控制才能满足。

## 触发条件

- 目标合约接受外部部署的合约地址（如 `setSolver(address)`），并按其返回值/代码大小判定。
- 要求 runtime 极小（如 ≤10 opcodes）或要求特定固定返回值。
- 攻击者账户有测试网/主网 ETH 支付 gas，可发送带任意 data 的交易（web3/ethers/钱包均可）。

## 利用步骤

1. 构造 runtime：把要返回的 32 字节值写入内存并 `RETURN(0x80, 0x20)`；返回 42 即 `602A60805260206080f3`。
2. 拼接 init code：`600a600c600039600a6000f3` + runtime（长度/偏移按实际 runtime 调整）。
3. 发送部署交易：`web3.eth.sendTransaction({from: player, data: "0x600a600c600039600a6000f3602A60805260206080f3"}, cb)`，在回执 `contractAddress` 取新合约地址。
4. 调用目标 `setSolver(<新地址>)` 完成登记。
5. 验证：对该地址发起调用应返回 32 字节 `0x…2a`；挑战/业务判定通过。

## PoC

```javascript
// init code(12B) + runtime(10B)
var bytecode = "0x600a600c600039600a6000f3602A60805260206080f3";
web3.eth.sendTransaction({from: player, data: bytecode}, function (err, res) {
    console.log(res); // 回执中的 contractAddress 即 solver 地址
});
// 把返回的地址登记给目标合约
await contract.setSolver("<回执中的 contractAddress>");
```

```text
init : 60 0a   PUSH1 0x0a      ; runtime 长度
       60 0c   PUSH1 0x0c      ; runtime 偏移
       60 00   PUSH1 0x00      ; 目标内存
       39      CODECOPY
       60 0a   PUSH1 0x0a
       60 00   PUSH1 0x00
       f3      RETURN
runtime: 60 2A  PUSH1 0x2A      ; 42
         60 80  PUSH1 0x80
         52     MSTORE
         60 20  PUSH1 0x20
         60 80  PUSH1 0x80
         f3     RETURN
```

## 变体与关联

- **变体**：返回任意 32 字节值改 `PUSH1` 立即数（大值用 `PUSH32`）；返回动态长度用多次 `MSTORE8`；需要接收 calldata 时手写 4 字节选择器比较 + `JUMPI`；EIP-1167 minimal proxy 是同一"手写极简 runtime"思路的工程化版本。
- **关联卡**：[[blockchain-solidity-evm-disassembly-stack-reasoning-function-recovery]]（从链上 opcode 逆向还原函数与返回值，与本卡"手写构造"互补）；[[blockchain-solidity-unverified-contract-raw-calldata-interaction]]（无源码合约的裸 calldata 交互）。
- **边界**：原文 PoC 在测试链上验证通过；EIP-170 只限制 runtime 大小，init code 本身另有 EIP-3860 的 49152 字节上限，极小合约远低于两者。

## 检测与防御

- **链上监控**：runtime 极短、无编译器元数据（如 `a264...` CBOR 尾）的合约可作为可疑特征；部署交易 `to` 为空且 data 极短也值得告警。
- **业务侧**：不要仅凭某个地址的返回值/代码大小做信任决策，应校验代码哈希或已知工厂来源；对"用户可注册任意合约地址"的接口增加白名单。
- **EVM 层**：不存在"代码太短"的防御，极简合约与正常合约同等可执行；防御只能在应用层完成。
