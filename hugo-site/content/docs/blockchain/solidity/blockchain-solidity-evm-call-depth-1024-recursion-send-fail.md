---
id: blockchain-solidity-evm-call-depth-1024-recursion-send-fail
title: EVM 调用深度上限 1024 递归耗尽：攻击合约自递归 1023 层后调用目标 sendether，使 send 因深度限制失败而合约未检查返回值仍认为已付款（旧 EVM）
type: scenario
domain: blockchain
path: blockchain/solidity
technique: evm-call-depth-1024-recursion-exhaustion-send-fail
tags:
- blockchain
- ethereum
- evm
- solidity
- call-depth
- recursion
- send
- unchecked-return
- evm-limits
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1397
  verified_at: '2026-12-19T22:49:17+08:00'
  notes: 已对照原文核对：call depth 1024 限制、递归 1023 次再调 sendether 使 send 因深度失败、原代码片段（addr.send(20 ether); var thesendok = true;）与 hack() while(count<1023) 自递归代码、修法 if (!addr.send(20 ether)) { throw; } 均与原文一致；EIP-150 63/64 与 2300 gas 等边界已标明为外部背景（原文未提）。原文未给完整可运行合约，卡内已注明未实测。未复现
url: /docs/blockchain/solidity/blockchain-solidity-evm-call-depth-1024-recursion-send-fail/
draft: false
kb_aliases:
- 调用深度 1024 限制攻击
- Call depth attack
- 递归 1023 层后调用目标函数
- send 因调用栈深度失败
- call depth 耗尽使 send 返回 false
- hack() 自递归 1023 次
---

## 一句话结论

EVM 的调用深度（call depth）上限为 1024，每次 message call 使深度加一；攻击合约先自递归 1023 层（每层都是一次 call），再在该深度上调用受害合约的 `sendether()`，其中 `addr.send(20 ether)` 就成了第 1024 层调用而失败（`send` 失败只返回 `false`、不回滚）；若受害合约不检查 `send` 返回值、照常把「已付款/发送成功」当作事实继续执行，攻击者就实现了「未付款但合约认为已付款」的状态错误。修法是每次涉及 call depth 增加的地方都检查返回值：`if (!addr.send(20 ether)) { throw; }`。原文未提 EIP-150，但该手法主要成立在旧 EVM 上（EIP-150 的 63/64 gas 规则后受区块 gas 限制实际难以递归到 1024 层，见边界）。

## 原理

- **EVM 调用深度硬上限**：原文指出 call depth 被限制为 1024；一个合约可以通过 message call 调用其它合约，被调用合约可以继续 message call，甚至递归调回自己。嵌套调用数量达到 1024 时，新的调用会失败。
- **攻击侧如何耗尽深度**：攻击者先递归调用一个合约 1023 次（每层 call 把深度 +1，到达深度 1023），然后在该深度调用开发者合约函数 `sendether()`；`sendether()` 里再发起 `addr.send(20 ether)` 时，这次 send 处于第 1024 层，因深度上限而失败。
- **为什么有危害**：原文的受害代码 `addr.send(20 ether); var thesendok = true; ...` 没有检查 send 的返回值——「用户会认为无论如何此函数都会被处理 / 无论如何都会返回 true」。`send` 失败时只返回 `false` 而不回滚整笔交易，因此合约会带着「已发送 20 ether」的假设继续执行后续逻辑，造成状态与事实不一致；调用者（攻击者）就能在未实际付款的情况下拿到合约按「已付」假设给予的权益。
- **原文还提到 fallback**：作者给出 `function fallback(){...}` 并说「用户会认为我们既然已经定义了 fallback 函数，那么应该就万无一失了」——即使目标地址有 fallback，send 仍会因调用深度这一 EVM 硬限制而失败。
- **修法**：原文的正确写法是在每次涉及到 call depth 增加的地方检查调用返回：`if (!addr.send(20 ether)) { throw; }`，失败即回滚整笔交易，状态不会推进。
- **边界（外部背景）**：EIP-150 引入 63/64 gas 规则后，每层嵌套 call 最多把 63/64 的剩余 gas 转给子调用，受区块 gas 上限约束已无法递归到 1024 层；此外 `send` 只给接收方 2300 gas 补贴（接收合约 fallback 稍复杂也会失败，是另一种让 send 失败的手段）。所以本卡手法主要适用于 EIP-150 之前的旧链/旧 EVM 环境；现代环境下让 send 失败的常见手段是接收合约 revert 或耗尽 2300 gas（见关联卡）。

## 触发条件

- 受害合约的转账逻辑用 `send`（或 `call`）向某地址转 ETH，且不检查其返回值（或检查了也不 revert），后续逻辑按「已付款」假设继续执行。
- 旧 EVM（EIP-150 之前）允许攻击者在可承受的 gas 内把嵌套调用深度推到 1023 层再调用受害函数；现代 EVM 受 63/64 gas 规则和区块 gas 上限约束，难以做到。
- 攻击者能部署并调用自己的递归合约（自递归 1023 层后调用受害合约函数）。
- 原文示例：`sendether()` 里 `addr.send(20 ether)` 之后直接 `var thesendok = true;`（未检查 send 返回值）。

## 利用步骤

1. 审计目标合约的 `.send(...)` / `.call...` 调用点：是否检查返回值、之后是否按「已付款」继续更新状态或发放权益。
2. 部署攻击合约：`hack()` 先递归调用自身约 1023 次（`while (count < 1023) { this.hack(); count++; }`），在计数到 1023 时调用目标合约的 `sendether()`（原文 `thecallingaddr.call("sendether")`）。
3. 目标 `sendether()` 内的 `addr.send(20 ether)` 处于深度 1024 → 因 call depth 上限失败，返回 `false`。
4. 合约没有检查返回值，继续执行 `var thesendok = true; ...` 等基于「已付款」假设的状态更新/逻辑 → 未付款但合约认为已付。
5. 防御修法：`if (!addr.send(20 ether)) { throw; }`，失败即 revert 整笔交易。

## PoC

原文的受害合约片段（示意）：

```solidity
function sendether() {
    address addr = 0x6c8f2a135f6ed072de4503bd7c4999a1a17f824b;
    addr.send(20 ether);
    // 用户会认为无论如何此函数都会被处理
    var thesendok = true;
    // 用户会认为无论如何都会返回 true
    ...
}
```

攻击合约片段（原文示意）：

```solidity
function hack() {
    var count = 0;
    while (count < 1023) {
        this.hack();
        count++;
    }
    if (count == 1023) {
        thecallingaddr.call("sendether");
    }
}
```

修复写法（原文）：

```solidity
function sendether() {
    address addr = 0x6c8f2a135f6ed072de4503bd7c4999a1a17f824b;
    if (!addr.send(20 ether)) {
        throw;
      // 防止有人攻击，提前进行检查
    }
    var thesendok = true;
    ...
}
```

说明：原文代码为示意片段（`thecallingaddr` 未定义、`call("sendether")` 为旧语法、`hack()` 的递归计数写法仅为表达「先递归 1023 层再调用」），未给出完整可运行合约，也未实测。

## 变体与关联

- **同 sink 卡（未检查返回值）**：[[blockchain-solidity-unchecked-send-call-return-value-state-advance-withdraw-drain]]——该卡主场景是「send/call 返回值未检查 → 状态推进」，让 send 失败的主手段是接收合约 fallback revert / 耗尽 2300 gas（其原理与变体里把 1024 深度列为旧 EVM 的失效原因之一，但未展开递归耗尽代码与公式）；本卡专讲「调用深度 1024 递归耗尽」这一使 send 失败的 EVM 硬限制手法与攻击合约递归模式，并给出原文 `hack()` 递归代码与 `if (!send) throw` 修法。
- **现代等价手段**：`send` 只给 2300 gas，接收合约 fallback 里 `revert()` 或做 >2300 gas 的操作即可让 send 失败（见 [[blockchain-solidity-unchecked-send-call-return-value-state-advance-withdraw-drain]]）。
- **关联**：`callStackIsEmpty()` 类调用栈深度预检、改用 `transfer()`（失败自动回滚）或 pull-payment 模式。
- **边界**：EIP-150 后 63/64 gas 规则 + 区块 gas 上限使 1024 深度难以到达，本卡手法属旧 EVM 时代技巧；现代链上主要靠接收合约拒收/耗 gas 让 send 失败；合约若检查返回值并 revert 则攻击不成立（原文修法）。

## 检测与防御

- **防御**：所有低层调用检查返回值（`require(addr.send(amt))` / `if (!addr.send(amt)) throw;`），失败即回滚整笔交易；关键处用 `if (this.balance > ...)` 等状态断言；用 `transfer()` 或 pull-payment（先记账，用户自行 `withdraw()`，提款前清零余额并加重入锁）。
- **检测**：合约中出现裸 `.send(...)` 后直接写状态、无 `require/if` 检查；同一交易中出现深度极大的嵌套调用（旧 EVM 上接近 1024 层）。
- **加固**：使用现代 EVM（EIP-150 后）与静态分析工具检查未检查的低层调用返回值（SWC-104）。
