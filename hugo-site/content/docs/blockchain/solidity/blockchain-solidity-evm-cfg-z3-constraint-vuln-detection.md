---
id: blockchain-solidity-evm-cfg-z3-constraint-vuln-detection
title: 以太坊合约字节码静态分析：solc/evm disasm → 基本块与控制流图 → z3 约束求解（CALLDATASIZE→BitVec、LT→If(ULE)、JUMPI→非零/取反）检测整数溢出与重入
type: scenario
domain: blockchain
path: blockchain/solidity
technique: evm-cfg-z3-constraint-vuln-detection
tags:
- blockchain
- solidity
- evm
- static-analysis
- z3
- cfg
- symbolic-execution
- integer-overflow
- reentrancy
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1374
  verified_at: '2026-12-18T18:59:33+08:00'
  notes: 已对照原文与全部 5 张图核对：字节码三段结构（部署/runtime/43 字节 auxdata）、solc --bin/--bin-runtime/--asm/--abi 示例、EVM 栈 256bit×1024、Overflow 合约 add(uint) 汇编与 evm disasm 逐行对照（selector 0x1003e2d2、CALLVALUE 检查）、11 个基本块 CFG 与边集、z3 建模（Id_size=BitVec(256)、LT→If(ULE(4,Id_size),0,1)、JUMPI→!=0、Not 取反判 fall-through）、整数溢出 UGT 判据与重入两条检测维度均与原文一致。dedup 仅命中本卡自身，无重复；非版本化漏洞卡，未设 affected_versions；domain=blockchain 与 path 第一段一致；卡内无出处 URL/作者/机构名。
url: /docs/blockchain/solidity/blockchain-solidity-evm-cfg-z3-constraint-vuln-detection/
draft: false
kb_aliases:
- 智能合约静态分析
- EVM 字节码控制流图
- z3 约束求解 检测合约漏洞
- 合约整数溢出 z3 检测
- 重入漏洞静态检测
- solc evm disasm
- oyente 约束求解
---

## 一句话结论

无源码的以太坊合约也能静态分析：`solc --bin-runtime/--asm` 或 `evm disasm` 得到 EVM 反汇编 → 按跳转指令切出基本块并连边得到控制流图（CFG）→ 用 z3 把基本块里的指令编码成约束（输入长度 `CALLDATASIZE` 用 `BitVec` 变量，`LT/EQ` 等比较用 `If(ULE(...),0,1)` 之类表达式，`JUMPI` 条件用 `expr != 0`，不满足时对 `expr` 取反看 fall-through 是否可达）→ 在 `ADD` 等指令处加溢出判据 `UGT(first, first+second)` 求 `check_sat()`；再配合 `call` 指令是否设 gas 限制、`call` 之后是否还有状态操作两条规则，即可静态定位整数溢出与重入。

## 原理

- **字节码结构与分析入口**：合约编译产物分三段——部署代码 + runtime 代码 + auxdata（原文示例 43 字节，形如 `a165627a7a72305820…0029`）。部署后链上执行的是 runtime 代码：`solc --bin-runtime` 给出 runtime + auxdata，`solc --bin` 前面多出部署代码（`6080604052348015600f57600080fd5b50603580601d6000396000f300` 这种）；`solc --asm` 的 `EVM assembly:` 段对应部署代码、`sub_0: assembly` 段对应 runtime 汇编；`evm disasm <bytecode>` 可把 runtime 字节码反汇编成「地址: 助记符」列表（`Missing opcode 0xfe` 即 `invalid`）。
- **EVM 栈机模型**：EVM 为栈式虚拟机，字长 32 字节（256 位）、栈最多 1024 个字；指令集约 142 条（`LT/GT/EQ/ISZERO/CALLVALUE/CALLDATALOAD/CALLDATASIZE/MLOAD/MSTORE/SLOAD/SSTORE/JUMP/JUMPI/PUSH/DUP/SWAP` 等）。反汇编里 selector 分发靠 `CALLDATASIZE < 4` 检查 + `CALLDATALOAD(0)` 除以 2^224 再 `AND 0xffffffff` 取前 4 字节（如 `keccak256("add(uint256)")` 前 4 字节 `0x1003e2d2`）；非 payable 函数体开头有 `CALLVALUE` 检查。
- **基本块与 CFG**：三条原则切基本块——(1) 程序首条指令或跳转目标起新块；(2) 跳转/分支/循环指令作为当前块最后一条并结束当前块；(3) 其余顺序加入。块间按跳转关系连边（条件跳转两条边，直接跳转一条边）；CFG 中每个菱形（跳转条件）就是一条待求解的约束。原文把示例反汇编切成 11 个基本块并画出 CFG。
- **z3 编码规则**（原文示例）：把 `stack=[]`、`memory={}`、`storage={}` 当执行状态；`CALLDATASIZE` → `BitVec("Id_size", 256)` 位向量变量；`LT` → 原文写法 `If(ULE(4, Id_size), 0, 1)`；`JUMPI` → 该表达式 `!= 0`，用 `solver.add(exp); check()==sat` 判跳转分支可达；再 `solver.add(Not(exp))` 判 fall-through 分支（`solver.push()/pop()` 隔离约束上下文）。
- **整数溢出判据**：在 `ADD` 处取栈顶两值 `BitVecVal(first, 256)`、`BitVecVal(second, 256)`，`computed = first + second`，加约束 `UGT(first, computed)`（“加数大于和”）后 `check_sat()` 为 sat 即可能存在溢出（原文引 oyente 的 `checkOverflow` 写法；Solidity 0.8 之前 uint256 会发生 wrap）。
- **重入的两条检测维度**：① 看 `call(gas, address, value, in, insize, out, outsize)` 第一个参数（gas 限制）是否设置——不指定默认转发全部可用 gas，有重入风险；② 看 `call` 指令之后是否还有其他 storage/状态操作（先转账、后改账本即违反 checks-effects-interactions）。
- **转账三种写法与防重入**：`address.transfer(amount)` / `address.send(amount)` 发送失败分别抛异常/返回 false，且只给 2300 gas，可防重入；`address.gas(gas_value).call.value(amount)()` 默认转全部 gas，不能防重入。修复方式是先改账号余额（`balances[msg.sender] -= amount;`）再 `call`。

## 触发条件

- 需要分析只有 runtime 字节码（未开源/链上取回）或批量初筛的 Solidity 合约。
- 待分析逻辑能被 z3 位向量/布尔表达式表达（如 `CALLDATASIZE` 长度判断、`ADD` 溢出、`call` gas 参数）。
- 合约编译器 < 0.8（整数溢出可发生，无 SafeMath 时）或使用 `call.value` 且状态更新在外部调用之后（重入）。

## 利用步骤

1. `solc --bin-runtime test.sol` 取 runtime 字节码（`--bin` 取含部署代码的整段），`solc --asm --optimize` 或 `evm disasm test.bytecode` 得反汇编。
2. 按基本块三原则切块（跳转目标起新块、跳转/分支/循环收尾），按跳转关系连边画 CFG。
3. 抽象解释：`CALLDATASIZE`/`CALLDATALOAD` 输入换成 z3 位向量变量，`LT/GT/EQ` 换 `If(ULE/UGT(...))` 或谓词表达式，`JUMPI` 的条件成为约束。
4. 对分支分别 `solver.add(expr)` 与 `solver.add(Not(expr))` 后 `check()`，确认跳转/fall-through 路径可达性。
5. 在 ADD 类指令路径上加 `UGT(first, computed)` 判溢出；在 CALL 处检查 gas 参数与后续状态操作判重入。
6. 定位可疑函数/路径后回源码复核并构造 PoC。

## PoC

```python
# 原文（引 oyente）整数溢出判据
def checkOverflow():
    first = stack.pop(0)
    second = stack.pop(0)
    first = BitVecVal(first, 256)
    second = BitVecVal(second, 256)
    computed = first + second
    solver.add(UGT(first, computed))
    if check_sat(solver) == sat:
        print "have overflow"
```

```python
# 原文基本块 1 的 z3 建模：CALLDATASIZE 长度变量 + LT 比较 + JUMPI 分支
from z3 import *
Id_size = BitVec("Id_size", 256)
exp = If(ULE(4, Id_size), 0, 1) != 0
solver = Solver()
solver.add(exp)
if solver.check() == sat:
    print "jump to BasicBlock3"
# fall-through：对 Not(exp) 再 check（solver.push()/pop() 隔离）
```

```solidity
// 原文重入示例关键两行（先退币后改账本 → 重入）
receiver.call.value(amount)();
balances[msg.sender] -= amount;
```

## 变体与关联

- 关联：[[blockchain-solidity-evm-disassembly-stack-reasoning-function-recovery]]（EVM 反汇编手工栈推演还原函数逻辑）、[[blockchain-solidity-online-decompiler-pseudocode-source-recovery]]（在线反编译伪代码）；攻击场景见 [[blockchain-solidity-reentrancy-withdraw-call-before-zero-drain]]、[[blockchain-solidity-integer-overflow-add-mul-transfer-mint]]。
- 变体：同一条「反汇编→CFG→z3」流水线可换谓词检测其它属性（如缺 `msg.sender` 校验、storage 写入路径可达性）。
- 边界：Solidity ≥0.8 内置检查或 SafeMath 时溢出约束为 unsat；z3 对 EVM 全语义（KECCAK256、动态内存、外部调用）建模困难，原文只演示线性/位向量可表达部分（`LT`、`ADD`），真实符号执行工具（oyente 等）需扩展建模。

## 检测与防御

- 静态分析侧：搜 `ADD` 判 `UGT(first, first+second)` 溢出；看 `CALL` 指令 gas 参数与 `CALL` 之后是否还有 `SSTORE` 等状态操作；可用 oyente 这类符号执行框架自动化。
- 合约开发侧：Solidity ≥0.8 或 SafeMath；遵循 Checks-Effects-Interactions（先改状态再外部调用）；优先 `transfer`/`send`（2300 gas）或加 nonReentrant 锁；外部调用限制 gas。
