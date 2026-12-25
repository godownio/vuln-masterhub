---
id: blockchain-solidity-pool-decrement-before-reward-division-overpay
title: 奖池分成结算顺序缺陷：先把己方注额从总池扣掉再算 reward，分母缩小让先提款者多领甚至吞掉整个奖池
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-pool-decrement-before-reward-division-overpay
tags:
- blockchain
- solidity
- business-logic
- state-order
- reward
- payout
- parimutuel
- overpayment
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1419
  verified_at: '2026-12-20T11:02:19+08:00'
  notes: 已对照原文核对：先扣减胜方总池再算 reward 的结算顺序与原文竞猜合约 withdraw 两分支代码一致，数值推演（L=1000、两胜方各 100 → 先提者 reward=1000、后提者除零 revert）复核无误；原文未给链上 PoC，confidence=medium 合理。未实际复现。
url: /docs/blockchain/solidity/blockchain-solidity-pool-decrement-before-reward-division-overpay/
draft: false
kb_aliases:
- reward 计算顺序错误
- 分成前先扣减总池
- 奖池结算顺序漏洞
- 先提款者多领
- pool decrement before division
- 竞猜奖池结算顺序
---

## 一句话结论

竞猜/奖池类合约结算时，若写成「先把自己的注额从胜方总池里扣掉（`pool -= betBalance`）再按剩余池算分成 `reward = betBalance * losingPool / pool`」，分母比应得的「胜方总池」小，先提款者的 reward 被放大（极端情况下第一个胜方直接拿走整个输家奖池，后续胜方因分母为 0 除法 revert 领不到钱）；正确顺序应先用未扣减的总池计算 reward，再更新池余额。

## 原理

- **分成模型（parimutuel）**：胜方按下注比例瓜分输家奖池：`reward_i = bet_i * L / W`，其中 `W` 是胜负判定时**胜方总池**（含所有胜方注额），`L` 是输家总池。
- **错误写法**（原文结算函数两个分支同构，下面以反面赢 `status == 0` 为例）：
  ```solidity
  betBalance = negativeSet[msg.sender];
  if (betBalance > 0) {
      balanceOf[msg.sender] += betBalance;      // 先退本金
      negativeSet[msg.sender] -= betBalance;
      negativeBalance -= betBalance;            // 先把己方注额从胜方总池扣掉
      reward = (betBalance * positiveBalance) / negativeBalance; // 再用变小后的分母算分成
      positiveBalance -= reward;
      balanceOf[msg.sender] += reward;
  }
  ```
  此时实际计算的是 `reward_i = bet_i * L / (W - bet_i - 已提款者的注额)`，分母小于 `W`，且随提款推进越来越小。
- **数值推演**：输家池 `L = 1000`；反面有两名胜方 A、B 各下注 100（`W = 200`）。
  - A 先 `withdraw()`：`negativeBalance = 200 - 100 = 100`，`reward = 100 * 1000 / 100 = 1000` —— A 独立吞掉整个输家池（公平应得 500）。
  - B 再 `withdraw()`：`negativeBalance = 100 - 100 = 0`，`reward = 100 * 0 / 0` → 除以 0 直接 revert，本金+奖金都领不到。
  - 换注额比例（如 10 / 190）同样：先提款者略多领，最后一名胜方必然撞上分母为 0。
- **对称性**：`status == 1` 的正面分支 `positiveBalance -= betBalance; reward = betBalance * negativeBalance / positiveBalance;` 完全同构，任一分支都会触发。
- **为什么是可利用的**：胜负判定后提款顺序由交易排序决定，攻击者（作为胜方之一）只需抢在其他人之前调用 `withdraw()`（抢先打包 / 提高 gas / 贿赂排序），就能把本应分给所有胜方的奖池据为己有，其余胜方提款 revert。

## 触发条件

- 合约在胜负判定后的结算函数里，先用「总池 -= 己方注额」更新状态，再以更新后的总池为分母计算分成。
- 该场胜负已定、胜方至少两名；攻击者是胜方之一且能先于其他胜方调用提款（交易排序可得）。
- 合约内奖池余额足以支付被放大的 reward（即输家池已实际入账）。
- 整数除法为向下取整、无 SafeMath 不影响本缺陷；分母被扣到 0 时除法直接 revert。

## 利用步骤

1. 审计结算函数：找 `reward = betBalance * otherPool / thisPool` 这类公式，检查 `thisPool` 在被除数使用之前是否已经被 `-= betBalance`（或之前提款者的累计扣减）。
2. 确认自己处于胜方，且 `W - bet_i > 0`。
3. 在胜负判定后第一时间调用 `withdraw()`（抢跑 / 高 gas / private mempool），让自己成为第一个提款者。
4. 领取被放大的 reward（极端情况下等于整个输家池）；后续胜方或因分母过小少领，或因分母为 0 revert。

## PoC

```solidity
// 结算函数缺陷形态（原文两个分支同构，此处为反面赢分支，已泛化命名）
function withdraw() public {
    uint256 betBalance;
    uint256 reward;
    if (status == 0) {
        betBalance = negativeSet[msg.sender];
        if (betBalance > 0) {
            balanceOf[msg.sender] += betBalance;
            negativeSet[msg.sender] -= betBalance;
            negativeBalance -= betBalance;                              // 先扣减胜方总池
            reward = (betBalance * positiveBalance) / negativeBalance;  // 再用变小后的分母
            positiveBalance -= reward;
            balanceOf[msg.sender] += reward;
        }
    }
    // status == 1 分支同构：positiveBalance -= betBalance 后再除以 positiveBalance
}

// 正确顺序：先用未扣减的总池算 reward，再更新状态
// reward = (betBalance * positiveBalance) / negativeBalance;
// negativeBalance -= betBalance;
// positiveBalance -= reward;
```

数值示例（L=1000，胜方 A、B 各 100）：A 先提 → `reward = 100*1000/(200-100) = 1000`；B 再提 → `100*0/0` revert。原文仅给出该结算代码与「会导致用户多领款」的结论，未附实测交易。

## 变体与关联

- 变体：同类「先更新再计算」顺序错误可出现在质押分红、手续费返佣、清算折扣等任何「比例 = 注额 / 池总量」的公式；检查顺序是审计固定项。
- 变体：若分母不是 `-= betBalance` 而是 `-= 已支付 reward`（把两张池混在一起更新），同样会递归放大或缩小后续分成。
- 关联：`[[blockchain-solidity-emergencywithdraw-zero-amount-order]]`（同为状态更新顺序缺陷，先清零导致转账 0）；`[[blockchain-solidity-casino-bet-return-value-revert-rollback-arbitrage]]`（同为竞猜类合约结算逻辑问题）。
- 边界：原文仅指出「发奖金时逻辑有误、应先算 reward 再变动参数、会导致用户多领款」，没有给出链上交易或数值 PoC，confidence 记 medium。胜方若只有一人，错误顺序下分母为 0 会 revert（表现为无法提款而非多领）。

## 检测与防御

- 结算公式审计：任何 `x = a * b / c` 中，若 `c` 在本函数里刚被 `-=` 修改过，几乎必为顺序错误；要求先用未修改的总量算完再更新状态。
- 单元测试/不变量测试：构造多胜方场景断言 `sum(reward) <= losingPool` 且每名胜方可得；对「单人胜方」断言不 revert。
- 修复建议：`reward = betBalance * losingPool / winningPool`（用更新前的 winningPool），随后统一更新 `winningPool -= betBalance`、`losingPool -= reward`；或缓存 `uint256 poolBefore = positiveBalance;` 再计算。
- 监控：结算期同一区块内多笔 `withdraw` 的 reward/event 与注额比例明显不符、后续胜方 `withdraw` 凭空 revert 的交易模式。
