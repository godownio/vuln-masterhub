---
id: blockchain-solidity-token-sale-fee-subtraction-underflow-refund-drain
title: 代币销售购买额减手续费下溢：_value < feeAmount 时 balances += _value - feeAmount 回绕成 2^256，1 wei 经 fallback 买币后按退币价换回全部 ether
type: scenario
domain: blockchain
path: blockchain/solidity
technique: token-sale-fee-subtraction-underflow-refund-drain
tags:
- blockchain
- solidity
- evm
- integer-underflow
- erc20
- ico
- token-sale
- fallback
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1429
  verified_at: '2026-12-20T15:07:01+08:00'
  notes: 已对照原文与图01-08核对：balances[msg.sender] += _value - feeAmount 下溢、1 wei 经 fallback、balanceOf 截图=2^256-10^13+1（复算一致，feeAmount=10^13）、1 SIT 退 0.5 ether、退回 (3x10^17+1)x2 枚代币取完、internal+fallback 可达、refundTokens 表述矛盾均已按原文标注；未执行 PoC
url: /docs/blockchain/solidity/blockchain-solidity-token-sale-fee-subtraction-underflow-refund-drain/
draft: false
kb_aliases:
- 代币销售 下溢
- feeAmount 下溢
- 买币 _value - feeAmount
- 1 wei 换巨额代币
- 退币兑 ether 抽干合约
---

## 一句话结论

代币销售合约购买分支 `balances[msg.sender] += _value - feeAmount` 没有要求 `_value >= feeAmount`，在 Solidity 0.4.x 无溢出检查下，向合约发送小于手续费的金额（原文发送 1 wei，经 fallback 进入购买逻辑）即触发减法下溢，代币余额变为 `2^256 - feeAmount + 1`（原文截图余额 `2^256 - 10^13 + 1`，即 feeAmount=10^13 wei）；再按 1 SIT 退 0.5 ether 的退币路径换回合约全部 ether（原文按 1 ether=1 SIT 发行、0.5 ether/SIT 回购，退回 `(3×10^17+1)×2` 枚代币把合约约 0.3 ether 连同刚发的 1 wei 一起取完）。

## 原理

- 旧版 Solidity（0.4.x）uint 运算不做溢出检查：`a - b` 在 `a < b` 时按 2^256 回绕。
- 购买逻辑（原文为 `internal`，外部不能直接调，但合约的 fallback 收到 ether 会调用它）：按 1 ether = 1 SIT 计价，扣手续费后执行 `balances[msg.sender] += _value - feeAmount;`。合约按正常路径假设 `_value` 足够大，没写 `require(_value >= feeAmount)`。
- 攻击者直接向合约转 1 wei 触发 fallback → `_value=1 < feeAmount` → `1 - feeAmount` 回绕成 2^256 级 → `balances[msg.sender]` 立即成为 `2^256 - feeAmount + 1`。原文截图 balanceOf 为 `115792089237316195423570985008687907853269984665640564039457583997913129639937` = 2^256 − 10^13 + 1，可反推 feeAmount = 10^13 wei。
- 变现路径：合约按 1 SIT 退 0.5 ether 回收代币，用巨额余额换出合约里的 ether。原文：退回 `(3^17+1)*2` 枚代币即可取完——按上下文为 `(3×10^17 + 1)×2`，即合约约 0.3 ether 余额加上刚转入的 1 wei，按 0.5 ether/SIT 折算。
- 网页端对购买金额的限制不是安全边界：合约本身没校验即可绕过；买币函数 `internal` 也挡不住（fallback 可达）。
- 原文对退款入口的表述有矛盾：先说找到的 `refundTokens` 要求“提款人必须是开发者”，后文又明确攻击者通过退币取回了钱；因此只确认存在按 0.5 ether/SIT 的退币换 ether 路径，不断言具体函数名。

## 触发条件

- Solidity 0.4.x（无 SafeMath/无溢出检查）的代币销售合约；
- 买币计算存在 `_value - feeAmount` 一类减法且不校验下限；
- 合约持有 ether 且存在按代币余额退回 ether 的函数；
- 攻击者能向合约转账触发 fallback（普通账户即可）。

## 利用步骤

1. 审计购买路径：找到 `balances[msg.sender] += _value - feeAmount` 一类减法，确认没有 `require(_value >= feeAmount)`。
2. 确认买币函数 `internal` 但 fallback 可把它当 `_value` 处理（直接转 ether 进入）。
3. 向合约发送 1 wei（`.call.value(1)()` 或 Remix 直接转 1 wei），触发下溢；检查代币余额变成 2^256 级（原文截图即 `2^256 - 10^13 + 1`）。
4. 调用合约的退币/赎回入口，按 0.5 ether/SIT 用巨额代币余额换回合约内全部 ether（原文退回 `(3×10^17+1)×2` 枚，把 0.3 ether 合约余额 + 1 wei 一起取回）。
5. 验证合约余额清零、自身余额增加。

## PoC

原文未给完整合约源码与可直接运行的 PoC；以下为按原文描述整理的最小攻击骨架（Solidity 0.4.x，退币函数名以占位符表示）：

```solidity
pragma solidity ^0.4.24;

contract Attack {
    address target;
    function Attack(address addr) public { target = addr; }

    function step1() public {
        target.call.value(1)();                    // 1 wei 触发 fallback -> _value - feeAmount 下溢，余额变 2^256 级
        // 原文：退回 (3*10^17 + 1) * 2 枚代币即可取完（合约约 0.3 ether + 1 wei，按 0.5 ether/SIT）
        // 调用目标合约的退币/赎回入口（函数名原文表述含糊，未断言）
    }

    function() public payable {}
}
```

## 变体与关联

- 同类整数回绕造币：[[blockchain-solidity-integer-overflow-add-mul-transfer-mint]]（SMT 加法/乘法、BEC batchTransfer、BTCR 分配下溢）、[[blockchain-solidity-safemath-assert-commented-noop-underflow-mint]]、[[blockchain-solidity-transfer-underflow-balance-wrap]]、[[blockchain-solidity-daysbank-transfer2-underflow-bootstrap-two-account]]。
- 变体：凡 `amount - fee` 无下限检查的扣费场景（兑换、分润、提现、退款计算）都可能下溢。
- 边界：用 SafeMath（sub 抛异常）或 Solidity ≥0.8 内建溢出检查则不可行；下溢余额必须有变现路径（退款/兑换/提币）才算完整危害。

## 检测与防御

- 防御：使用 SafeMath 或 ≥0.8 编译器；所有减法前 `require(_value >= feeAmount)`；fallback 收到的 ether 也要走同一套校验；不要以网页端限制代替合约校验。
- 检测：审计 uint 减法、余额累加与 `internal` 买币函数被 fallback 调用的路径；监控异常大额代币余额与退币换 ether 事件。
