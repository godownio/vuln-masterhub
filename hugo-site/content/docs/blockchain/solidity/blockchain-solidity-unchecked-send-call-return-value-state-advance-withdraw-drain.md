---
id: blockchain-solidity-unchecked-send-call-return-value-state-advance-withdraw-drain
title: Solidity send/call.value 返回值未检查：接收合约拒收（fallback revert/耗尽 2300 gas/调用栈 1024）使转账失败，已付状态仍置 true，后续提款函数被他人调用取走合约余额
type: scenario
domain: blockchain
path: blockchain/solidity
technique: unchecked-send-call-return-value-state-advance
tags:
- blockchain
- solidity
- ethereum
- unchecked-return
- send
- transfer
- fallback
- swc-104
- state-inconsistency
- evm
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1394
  verified_at: '2026-12-19T21:01:35+08:00'
  notes: 已对照原文全文与官方文档 Warning 截图逐条核对：send/call.value 返回值未检查、成功状态照常置位（payedOut/isCashed/当选）、后续 withdrawLeftOver 等提款出口、2300 gas 与调用栈 1024 失效原因、&& 串联变体、pull 支付修复均与原文一致；CPTest/Listing/PoC 代码与原文基本吻合（原文 send(amount) 未定义变量，卡内以声明的 winAmount 代入）；标题/别名/正文无来源 URL、文章 ID、比赛/题目/靶机名与作者信息；domain=blockchain 与 path 首段 blockchain 一致；原文未声明受影响版本，未填 affected_versions 正确；未发现需要另行拆卡的独立手法（push 支付阻塞与王位竞价题拒收属 DoS 已排除，符合规则）；dedup 复查：唯一 exact 为其自身，related 候选重入/evilReflex/selfdestruct/transferFrom 比较符等均非同利用链。
url: /docs/blockchain/solidity/blockchain-solidity-unchecked-send-call-return-value-state-advance-withdraw-drain/
draft: false
kb_aliases:
- send 返回值未检查
- call.value 未检查返回值
- SWC-104 未检查返回值
- send 失败 仍置已支付
- fail send 状态照常推进
- 提款函数 取走 winner 奖金
- 赎金未付 仍当选
---

## 一句话结论

`address.send(amount)` / `address.call.value(amount)()` 失败时只返回 `false` 而不回滚交易；合约若忽略这个返回值、在调用后照常把“已支付/已领取/已当选”状态置 `true`，攻击者让收款方成为一个拒收 ETH 的合约（fallback `revert()` 或消耗超过 2300 gas），`send` 就会失败但状态仍被推进——随后如 `withdrawLeftOver()` 这类依赖“已支付”状态的提款函数可被任何人调用取走合约全部余额（含 winner 的奖金），或在“先付补偿才让位”的竞价合约里不付一分钱就当上新王。

## 原理

- **`send` / `call.value` 与 `transfer` 的失败语义不同**：`transfer()` 失败会 `throw`（回滚整笔交易）；`send()` 只给接收方 2300 gas 补贴，失败返回 `false`；`call.value(amount)()` 转发全部可用 gas，失败也返回 `false`。`send`/`call.value` 失败本身不会回滚——除非调用方检查返回值并 `require`/`throw`。合约若写 `winner.send(amount); payedOut = true;` 而没检查返回值，发送失败后状态更新照常提交。
- **`send` 会失败的几种情形**：
  - 收款方是合约且其 `fallback`/`receive` 主动 `revert()`/`throw`；
  - 收款方 `fallback` 需要超过 2300 gas（如写 storage、调其它合约）→ gas 补贴耗尽 → 发送失败；
  - 旧 EVM 的调用栈深度上限 1024（`callstack` 限制，可由调用者用递归调用耗尽；这是早期 Solidity 文档对 `send` 的经典警告，EIP-150 的 63/64 规则后常规转账基本无法再打到 1024 深度）；
  - `call.value` 的外部调用把 gas 用尽或对方 `revert`。
- **忽略返回值导致的状态不一致**：典型代码 `winner.send(amount); payedOut = true;`；彩票合约 `winner.send(subpot); rounds[roundIndex].isCashed[subpotIndex] = true;`（`send` 失败仍把该轮标记为已兑奖）；王位竞价合约 `currentMonarch.etherAddress.send(compensation);`（应付给旧王的补偿没转出去，但新王仍完成了当选流程）。
- **攻击者如何利用**：
  - **让收款方拒收**：攻击者以合约身份成为 winner/中奖者/候选者，合约 `fallback` 里 `revert()`（或做 >2300 gas 的操作），使 `send` 返回 `false`。若合约在“已支付”后还有任何人可调的余额出口（如 `withdrawLeftOver()` 的 `require(payedOut); msg.sender.send(this.balance);`），此时该出口已被解锁，调用者把合约余额（原本属于 winner 的奖金）全部提走；
  - **不付对价拿到权益**：在“给旧王付补偿 → 自己当选”的合约里，只要发送补偿的 `send` 失败而合约不检查，调用者就能不付补偿完成当选；
  - **奖池被标记已领**：中奖者实际没收到奖金，但该轮被置为已兑奖，奖金滞留在合约或被后续路径利用。

## 触发条件

- 合约用 `send()` 或 `call.value()()` 向某个地址转 ETH，且不检查其布尔返回值（或检查后不 `revert`）；
- 发送调用之后，合约按“已支付”假设继续更新状态（置 `payedOut`/`isCashed`/当选标记等），后续逻辑依赖该状态；
- 攻击者能让收款地址是自己部署的合约（成为 winner/中奖者/候选者），且该合约 `fallback` 拒绝收款或消耗超过 2300 gas；
- 存在依赖错误状态的获利出口：任何人可调用的余额提取函数（如 `withdrawLeftOver()`）、未付款即完成当选、或未实际支付但被标记已领取的奖池。

## 利用步骤

1. 审计合约中所有 `.send(`、`.call.value(`、`.call{value:` 调用点，确认返回值是否被 `require`/`if` 检查，以及 `send` 之后是否还有状态写入与可被他人调用的出口函数。
2. 确认攻击者能以合约身份成为收款方（winner/中奖者/新王），并让 `fallback` 拒收（`revert()` 或耗 >2300 gas 的操作）使 `send` 返回 `false`。
3. 部署攻击合约并通过目标入口成为收款方（出价/投注/获胜）。
4. 触发漏洞函数（如 `sendToWinner()`/`cash()`）：`send` 失败返回 `false`，但 `payedOut`/`isCashed` 被置 `true`，交易因未检查而不回滚。
5. 调用后继提款/领取函数（如 `withdrawLeftOver()`：`require(payedOut)` 已通过且无权限校验），把 `this.balance` 转给自己；或在竞价类合约中直接享受“已当选”的权益。
6. （旧 EVM 变体）若目标合约在旧链上且没有其它让 `send` 失败的路径，可在调用栈深度达到 1024 时调用使 `send` 失败（gas 代价高，EIP-150 后基本不可行）。

## PoC

```solidity
// 漏洞模式：send 返回值未检查，发送失败也把 payedOut 置 true
contract CPTest {
    bool public payedOut = false;
    address public winner;
    uint public winAmount;

    function sendToWinner() public {
        require(!payedOut);
        winner.send(winAmount);   // 失败只返回 false，不回滚
        payedOut = true;          // 变成“已支付”
    }

    function withdrawLeftOver() public {
        require(payedOut);
        msg.sender.send(this.balance);   // 无权限检查：谁都能取走合约余额
    }
}
```

```solidity
pragma solidity ^0.4.18;

// 攻击合约：拒收 ETH，令 winner.send() / send(compensation) 失败
contract RejectEther {
    address target = <CPTest 地址>;

    function becomeWinner() public payable {
        // 视目标接口：通过调用目标入口成为 winner（或目标将 winner 设为攻击者）
        target.call.value(msg.value)(bytes4(keccak256("<setWinner 类入口>")));
    }

    function () public payable {
        revert();   // 拒收：send 返回 false，但目标交易继续执行
    }

    function drain() public {
        // payedOut 已被置 true；任何人都能调 withdrawLeftOver() 取走余额
        target.call(bytes4(keccak256("withdrawLeftOver()")));
    }
}
```

```solidity
// 同类模式：彩票兑奖 / 王位竞价
// 彩票：winner.send(subpot); rounds[roundIndex].isCashed[subpotIndex] = true;  // 发送失败仍标记已兑奖
// 竞价：currentMonarch.etherAddress.send(compensation); ... 补偿未付，新王仍当选
```

## 变体与关联

- 关联：[[blockchain-solidity-reentrancy-withdraw-call-before-zero-drain]]（同为 `call` 转账与状态更新顺序缺陷；该卡是重入反复提款，本卡是 `send` 返回值被忽略、失败也置“已支付”，随后任何人可调提款函数取走合约余额）、[[blockchain-solidity-casino-bet-return-value-revert-rollback-arbitrage]]（同有“返回值”但与 `send` 失败无关：赌场 bet 返回胜负布尔，攻击合约失败即回滚只保留赢局）、[[blockchain-solidity-cross-function-readonly-reentrancy-lock-bypass-stale-state]]、[[blockchain-solidity-emergencywithdraw-zero-amount-order]]。
- 变体：不限于 `send()`——`call`、`delegatecall`、`staticcall` 等低层调用均返回 `false` 而不回滚，凡 `call.value` 场景忽略返回值即同型；`if (winner.send(1000) && loser.send(10)) prizePaidOut = true; else throw;` 这类 `&&` 串联还会让任一方失败同时卡住另一方（两笔都发不出去）。
- 变体：`send` 的 2300 gas 补贴使任何较复杂的 `fallback` 都会失败；若要给接收方更多 gas，应改用 `call.value(v).gas(extraGasAmt)()` 并检查返回值。
- 变体：修复侧 pull 支付模式——把应付金额记入 `refunds[addr]` 映射，由用户自己调 `withdraw()` 提取（先清零余额再转账、检查 call 返回值、加 nonReentrant）；以及 `callStackIsEmpty()` 类调用栈深度预检。
- 边界：合约在 `send` 返回 `false` 时立刻 `throw`/`revert`（或改用 `transfer()`）则本卡攻击不成立；EIP-150 后调用栈深度 1024 几乎无法达到，现代链上主要靠“接收合约 fallback revert / 耗 >2300 gas”让 `send` 失败（2300 gas 补贴本身仍然存在）。

## 检测与防御

- 防御：所有低层调用必须检查返回值：`require(addr.send(amt))` 或 `(bool ok, ) = addr.call{value: amt}(""); require(ok, "send failed");`，失败就 `revert` 让状态一起回滚。
- 防御：优先 `transfer()`（失败自动回滚）；但推荐 pull-payment：合约只记账（`refunds[msg.sender] += ...`），由用户自己调 `withdraw()` 提款，转账前先把余额清零、用 `call` 并 `require(ok)`、加重入锁；提款函数要做权限校验（`msg.sender` 只能提自己的 `refunds[msg.sender]`）。
- 防御：不要把外部转账与状态推进耦合在同一笔交易里；发送失败时绝不能留下“已支付/已领取”标记；提款出口（如 `withdrawLeftOver()`）要限定调用者与金额。
- 检测：审计代码中 `.send(`、`.call.value(`、`.call{value:` 的返回值是否被忽略及其后是否紧跟状态写入（`payedOut = true`、`isCashed[...] = true`）；用 Slither 的 unchecked-low-level-calls 检测器（SWC-104）；测试时用 `fallback` 里 `revert()` 的拒收合约作为收款方走一遍流程，观察状态是否仍被置位。
- 检测指标：链上交易中 `send`/低层 `call` 失败但交易仍成功（`status=1`）的记录；`payedOut`/`isCashed` 置位但对应接收地址未产生入账的异常账本核对。
