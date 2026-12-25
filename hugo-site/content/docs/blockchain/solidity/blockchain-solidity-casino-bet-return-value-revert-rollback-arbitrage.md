---
id: blockchain-solidity-casino-bet-return-value-revert-rollback-arbitrage
title: 链上赌场 bet 返回胜负布尔且同交易结算：包裹合约失败即 revert 只保留赢局，奖金复投倍增后签名调 reset 取款
type: scenario
domain: blockchain
path: blockchain/solidity
technique: bet-return-value-revert-rollback-arbitrage
tags:
- blockchain
- solidity
- defi
- casino
- revert
- return-value-oracle
- signature-replay
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1065
  verified_at: '2026-12-11T13:32:15+08:00'
  notes: 已对照原文0x01 Casino Avengers核对：bet返回bool成功标志、包裹合约require(success)失败时仅回滚该次下注调用帧并由外层低层call捕获重试、赢局余额翻倍复投、cnt=197换超大betN常量使~~~balance命中99.5 ether后签名调reset，及pause/reset用ECDSA.recover签名字节去重可被ERC-2098紧凑签名复用（引用既有卡），均与原文EXP一致；已修正原文中整笔交易回滚的表述为调用帧回滚
url: /docs/blockchain/solidity/blockchain-solidity-casino-bet-return-value-revert-rollback-arbitrage/
draft: false
kb_aliases:
- bet 返回值信息泄漏套利
- 赌博合约 revert 回滚套利
- Casino Avengers
- 只保留赢局资金累积
- reset 取款 ~~~ 位运算
---

## 一句话结论

链上赌博合约 `bet(amount)` 用 `gasleft`/区块数据做“随机”判定，输赢都直接改余额并以布尔返回值告知结果；攻击合约包一层 `bool ok = casino.bet(x); require(ok);`，输就 revert 让该次下注连同扣款一起回滚（外层用低层 call 捕获后重试）、赢就把奖金滚入下一注并指数增长，等于把随机性变成“事后可挑选”；余额到达按位取反的目标值（循环条件 `~~~balance != 99.5 ether`，在特定轮次换用超大 betN 常量让余额绕位）后，再用历史交易里复用出的管理员签名调用 `reset(signature, receiver, amount, salt)` 把资金转走。

## 原理

- **结果以返回值+同交易状态暴露**：`bet` 根据可观察链上量（如 `gasleft`、区块哈希、时间戳）判定胜负，赢则加余额、输则扣余额，并 `return success`。防守方假设“输赢已定”，但对可以自建合约的对手方，这个返回值就是可编程的 oracle。
- **revert 选择性回滚**：攻击合约调用 `casino.bet(amount)` 后 `require(success)`。失败时 revert 只回滚这次下注调用帧内的状态（含本局扣款），外层循环用低层 `call` 捕获失败后以相同余额重试，因此只承担 gas；成功时返回 true、状态保留，赢得的奖金留在合约。
- **奖金复投倍增**：每局把当前余额全部作为下一注（`betN = balance`），成功即翻倍；循环到 `~~~balance`（按位取反）等于目标值时停止。原文在 `cnt == 197` 时把 `betN` 换成一个精心构造的超大常量，利用合约余额加减的绕位让 `~~~balance` 精确命中 `99.5 ether`，从而使 `reset` 路径成立——这一步需要按目标合约的算术行为离线调参。
- **签名门控复用**：`pause`/`reset` 走 `ECDSA.recover` 签名校验且对“用过的签名”去重，但去重只比较原始签名字节；支持 ERC-2098 紧凑签名形态（`r` + `yParityAndS`）即可把历史交易里的 (r,s,v) 变形成不同字节重新使用（签名重放本体见既有 ECDSA 签名字节去重卡，本条是其与赌博结算的组合应用）。
- **reset 的 `~~~` 计算**：reset 内部对用户资金做按位取反类运算再结算，必须让攻击合约余额满足其算术前提才能带走资金，原文通过上述 betN 调参达成。

## 触发条件

- 赌博/结算类合约：单局输赢在返回值或同一交易内状态中体现，且允许对手方以任意合约账户参与。
- 合约接受自建合约作为玩家（无 EOA 限制），且失败回滚的代价（gas）低于获胜收益。
- `pause`/`reset` 等特权函数用签名门控，去重仅比较签名字节或未对 ERC-2098 紧凑形态归一化。
- 存在像 `reset` 这样按余额位运算结算、可被精确调参命中的取款路径。

## 利用步骤

1. 读合约：确认 `bet` 的随机源可观察、输赢直接改余额并返回 bool；确认 `reset`/`pause` 的签名校验与去重实现。
2. 从区块历史中按函数选择器筛出 `pause(bytes,bytes32)`、`reset(bytes,address,uint256,bytes32)` 交易，提取签名并将 (r,s,v) 转成紧凑形态（`r` 与 `yParityAndS`）。
3. 先调 `pause` 解除暂停，再 `deposit` 入金。
4. 部署攻击合约循环：`require(casino.bet(balance))`，成功则复投；按目标合约算术在特定轮次调整 betN 常量，直至 `~~~balance` 命中目标值。
5. 用变形后的签名调用 `reset(signature, receiver, amount, salt)`，把资金发给指定接收者，`selfdestruct` 提走收益。

## PoC

```solidity
function bet(uint256 amount) public {
    bool success = casino.bet(amount);   // 输赢在同交易内结算并返回
    require(success);                    // 输 -> 整笔 revert，只保留赢局
}

function run() public {
    casino.pause(pauseCompactSig, pauseSalt);   // ERC-2098 紧凑签名复用历史签名
    casino.deposit{value: 0.5 ether}(address(this));
    uint256 balance = 0.5 ether;
    uint256 betN = 0.5 ether;
    uint256 cnt = 0;
    while ((~~~balance) != 99.5 ether) {        // 按位取反目标条件
        if (cnt == 197) {                       // 特定轮次切换构造常量
            betN = <按目标合约算术离线调参得出的超大常量>;
        }
        (bool ok, ) = address(this).call(abi.encodeWithSignature("bet(uint256)", betN));
        balance = casino.balances(address(this));
        betN = balance;
        if (ok) cnt += 1;                       // 只统计赢局
    }
    casino.reset(resetCompactSig, payable(receiver), 1 ether, resetSalt);
    selfdestruct(payable(player));
}
```

紧凑签名变形（Python/web3 侧）：

```python
r = '0x' + sig[0:64]
yParityAndS = (yParity << 255) | int('0x' + sig[64:128], 16)  # ERC-2098
compact = r + hex(yParityAndS)[2:]
```

## 变体与关联

- 同族：所述“返回值/同交易状态即 oracle”可泛化到抽奖、开宝箱、轮盘等任何把结果落在同交易内的链上游戏；固定成本相比期望收益为正即可持续套利。
- 随机数相关卡：`gasleft`、`blockhash`、`block.timestamp` 等可观察量做随机源的预测/操纵手法（另有专卡）。
- 签名字节去重绕过本体（ECDSA 延展性 / ERC-2098 / 任意 k）见既有签名去重卡；本条只做组合引用。
- 边界：原文为 CTF 解题（confidence medium），`~~~` 调参与 betN 常量依赖具体合约算术，实际目标需重新推导；未在真实赌场合约验证。

## 检测与防御

- 结算设计：随机结果用 commit-reveal 或 VRF 在交易之外确定；失败也扣手续费/押金，使“revert 重试”无利可图；不在返回值中暴露本局结果。
- 签名：对 (r,s) 与 v 归一化后去重用 nonce 记账，不比较原始字节；同时拒绝紧凑签名的非规范形态或将其映射回标准形态计入 nonce。
- 取款逻辑：`reset` 的位运算结算加边界与不变量校验，禁止余额经算术绕位命中特殊值。
- 监控：同一合约高频 revert 的交易模式（失败尝试集中）与成功后的异常余额跳变。
