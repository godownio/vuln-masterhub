---
id: blockchain-solidity-evm-disassembly-stack-reasoning-function-recovery
title: EVM 反汇编手工栈推演：从 selector 分发到递归循环还原 Solidity 函数逻辑
type: scenario
domain: blockchain
path: blockchain/solidity
technique: evm-opcode-disassembly-stack-state-reasoning
tags:
- blockchain
- ethereum
- evm
- solidity
- reverse-engineering
- disassembly
- opcode
- stack-machine
cve: []
severity: info
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V957
  verified_at: '2026-11-18T06:22:30+08:00'
  notes: 已对照原文与全部5图核对：控制流图(selector 0x0dbe671f/0x4df7e3d0)、004E/0059、008A/00AB/00BE/00B7/00C8、0060返回块与逐块栈布局快照均与卡片一致；卡片未沿用原文对第二个ISZERO描述的笔误；dedup仅自身、无同链候选；教学向方法卡无漏洞危害但非DoS/半链，severity=info恰当；无版本区间
url: /docs/blockchain/solidity/blockchain-solidity-evm-disassembly-stack-reasoning-function-recovery/
draft: false
kb_aliases:
- EVM 反汇编分析
- 智能合约反汇编
- 合约 opcode 逆向
- 栈状态推演
- selector 分发识别
- solidity 字节码逆向
---

## 一句话结论

链上合约只有 EVM opcode、没有源码与符号，可以按固定套路手工逆向：先识别 calldata 长度检查与 4 字节 selector 分发表定位各函数入口，再从入口逐条维护栈布局推演值流，用 JUMPDEST/JUMP 回跳识别编译器展开的循环与递归，最后按 MLOAD/MSTORE(0x40) 与 RETURN 还原 ABI 返回值——文中以 `a()` 调用 `self(2)` 的简单合约完整演示了该流程。

## 原理

- **字节码即全部信息**：Solidity 编译出的 EVM 字节码中，函数边界、变量与递归结构都被编译成跳转与栈操作，部署后链上只能取到 opcode 流；逆向就是把栈机的每条指令效果按序推演。
- **函数选择器分发**：入口先做 `CALLDATASIZE < 4` 检查（不足则回滚），再 `PUSH1 0x00; CALLDATALOAD` 取 calldata 前 32 字节，`PUSH29 0x0100...00; SWAP1; DIV`（除以 2^224）+ `PUSH4 0xffffffff; AND` 截出前 4 字节 selector，然后逐个 `PUSH4 <selector>; EQ; PUSH1 <函数体地址>; JUMPI`。selector 就是函数签名 keccak256 的前 4 字节，例如样本中 `a()` 为 `0x0dbe671f`、`b()` 为 `0x4df7e3d0`，可离线算出用于对照。
- **函数入口的 payable 检查**：nonpayable 函数体开头是 `CALLVALUE; DUP1; ISZERO; PUSH1 <继续地址>; JUMPI`；若 `msg.value == 0` 跳到函数体，否则顺序落入 `PUSH1 0x00; DUP1; REVERT` 回滚。
- **栈状态推演法**：EVM 是栈机，DUPn/SWAPn/POP 只调整位置、算术指令消费固定个数并压回结果、JUMP/JUMPI 的跳转目标与返回地址都显式压栈。逐条记录「指令执行前栈 → 执行后栈」，就能跟踪参数、返回地址与中间值；文中给出从 `008A` 到 `0060` 每个基本块的完整栈布局快照。
- **循环与递归的识别**：JUMPDEST 是 JUMP 合法落点；某基本块向后跳到已执行过的 JUMPDEST、并由条件 JUMPI 控制出口，即编译器生成的循环。样本中 `self(n)` 的递归被展开为 `0xAB`（`n > 1` 比较）与 `0xBE`（`n - 1` 后回跳 `0xAB`）之间的循环：`DUP3; GT; ISZERO; ISZERO; JUMPI` 决定进入递归分支还是 `0xB7` 的 `return 1` 分支；`0xC8` 处 `DUP3; MUL` 逐层累乘，实现 `n * self(n-1)`，最终 `self(2)` 的结果为 2。
- **返回值还原**：Solidity 把返回数据写到 `memory[0x40]`（空闲内存指针）指向处：`PUSH1 0x40; MLOAD` 取指针，`MSTORE` 写入返回值，`ADD 0x20` 更新指针，最后 `RETURN` 返回 `[offset, size)`。文中最终栈布局显示 `memory[0x80:0xA0]` 即 32 字节返回值。
- **减少手工量的工具**：ethervm.io/decompile、contract-library、ida-evm、porosity、ethdasm 可先给出反编译伪代码，再用栈推演核对关键分支（分发、比较、跳转、返回），两者结合效率最高。

## 触发条件

- 已取得目标合约的部署字节码或反汇编：链上 `eth_getCode`、编译产物、CTF/审计附件均可。
- 没有源码或源码不可信，需要确认实际执行逻辑（隐藏分支、后门、蜜罐判定、CTF 题逻辑）。
- 分析者掌握基础 opcode 语义（PUSH/DUP/SWAP/POP/CALLDATALOAD/CALLVALUE/EQ/GT/SUB/MUL/JUMP/JUMPI/MLOAD/MSTORE/RETURN）。

## 利用步骤

1. 反汇编字节码，先找入口：`CALLDATASIZE < 4` 的早期检查与一串 `PUSH4 <selector>; EQ; PUSH1 <addr>; JUMPI`，列出 selector 表与对应函数体地址；用 keccak 计算已知函数签名对照。
2. 逐个函数入口记录初始栈，确认 `CALLVALUE; DUP1; ISZERO; PUSH1 ...; JUMPI` 的 payable 检查及整型边界检查（如 `LT`/`GT` + `JUMPI` 的参数校验）。
3. 从入口沿控制流逐条推进栈模型：DUP/SWAP/POP 调整、算术指令计算、JUMP 弹出目标地址；每到一个 JUMPDEST 记录此刻完整栈布局。
4. 标记所有 JUMP/JUMPI 目标与来源，画出基本块图；回跳到更小地址的边构成循环/递归，条件 JUMPI 的分支对应 if/while/递归出口。
5. 在循环体内识别比较与递减（`DUP; GT; ISZERO; ISZERO; JUMPI` + `SUB`）和累积运算（`MUL`），还原递归函数；注意编译器在递归展开中插入的 SWAP/POP 只是栈整理，无业务含义。
6. 找 `PUSH1 0x40; MLOAD`、`MSTORE`、`RETURN` 序列还原返回值位置与长度，最终得到 ABI 返回的 32 字节结果。
7. 用 ethervm.io/decompile 等反编译工具交叉验证；工具输出可疑或混淆时，回到栈推演逐块核对。

## PoC

```solidity
// 样本合约（0.4.24）：a() 调用递归 self(2)，b() 对状态变量自增
pragma solidity ^0.4.24;
contract Tee {
    uint256 private c;
    function a() public returns (uint256) { self(2); }
    function b() public { c++; }
    function self(uint n) internal returns (uint256) {
        if (n <= 1) { return 1; }
        return n * self(n - 1);
    }
}
```

```text
# 反汇编关键结构（节选，偏移与样本一致）
0000  PUSH1 0x80; PUSH1 0x40; MSTORE          ; 初始化空闲内存指针
0005  PUSH1 0x04; CALLDATASIZE; LT; PUSH1 0x49; JUMPI   ; calldata < 4 字节 -> revert
000C  PUSH1 0x00; CALLDATALOAD; PUSH29 0x01..00; SWAP1; DIV; PUSH4 0xffffffff; AND
       PUSH4 0x0dbe671f; EQ; PUSH1 0x4e; JUMPI  ; a()
       PUSH4 0x4df7e3d0; EQ; PUSH1 0x76; JUMPI  ; b()
0049  PUSH1 0x00; DUP1; REVERT
004E  CALLVALUE; DUP1; ISZERO; PUSH1 0x59; JUMPI ; nonpayable 检查
0055  PUSH1 0x00; DUP1; REVERT
0059  POP; PUSH1 0x60; PUSH1 0x8a; JUMP
008A  PUSH1 0x00; PUSH1 0x94; PUSH1 0x02; PUSH1 0xab; JUMP  ; 参数 2
00AB  PUSH1 0x00; PUSH1 0x01; DUP3; GT; ISZERO; ISZERO; PUSH1 0xbe; JUMPI ; n > 1 ?
00BE  PUSH1 0x08; PUSH1 0x01; DUP4; SUB; PUSH1 0xab; JUMP      ; n-1 回跳，递归展开
00B7  PUSH1 0x01; SWAP1; POP; PUSH1 0xcd; JUMP                ; n<=1 返回 1
00C8  DUP3; MUL                                               ; n * self(n-1)
0060  PUSH1 0x40; MLOAD; ... MSTORE ... RETURN                ; 写返回值并返回
```

```text
# selector 校验（solidity >=0.4，等价于 keccak256("a()")[:4]）
a() -> 0x0dbe671f
b() -> 0x4df7e3d0
```

## 变体与关联

- **不同编译器版本的 dispatcher**：0.4.x 为逐个 `PUSH4 selector; EQ; JUMPI`；0.5+/0.8 仍是同构的 selector 表（顺序与地址布局可优化），部分合约用 `PUSH4 0xffffffff` 兜底或 fallback 分发，分析时按同样方法枚举 selector 与跳转表。
- **代理合约**：fallback 中的 `DELEGATECALL` 分发不在本卡范围，需结合存储槽与实现地址分析（见代理/存储碰撞相关卡）。
- **识别隐藏逻辑**：同目录 `blockchain-solidity-evm-guess-honeypot-detection` 用反汇编识别蜜罐幌子分支；本卡给出通用的栈推演方法，两者可配合确认可疑跳转条件是否可达。
- **工具链**：ethervm.io/decompile、contract-library、ida-evm、porosity、ethdasm 均为公开的 EVM 反编译/反汇编工具；工具输出是伪代码近似，涉及跳转表与优化代码时必须人工核对。
- **边界**：样本为 0.4.24 简单合约；内联汇编、yul 优化、混淆器（如控制流平坦化）会显著增加栈推演成本，需要按基本块批量建模。

## 检测与防御

- **审计侧（主要用途）**：对无源码或有源码的合约，先反编译再按本方法核对分发、校验与返回路径，重点确认条件跳转是否可被意外触发（隐藏 mint/owner 改写分支）、返回值是否与源码声明一致。
- **合约开发侧**：发布源码并用与字节码一致的编译器版本验证（etherscan 源码校验、solc `--metadata-hash` 对比），降低被恶意隐藏逻辑的风险；避免在合约中塞入高度混淆的汇编块，防止审计失效。
- **工具注意事项**：反编译器对栈上动态跳转（`JUMP` 目标由计算得出）常给出不完整控制流，必须用栈推演补齐；对代理与内联汇编部分单独建模。
