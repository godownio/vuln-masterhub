---
id: blockchain-solidity-erc20-fixed-price-buy-sell-multiplication-overflow-tradetrap
title: 固定价 ERC20 代币合约买卖价格换算乘法溢出（CVE-2018-12067/TradeTrap 类）：旧版 Solidity 无 SafeMath，owner 设 sellPrice=2^255+1 后 sell(2) 使 amount*sellPrice 回绕，只收到 2 wei；buy 的 msg.value*buyPrice 同理
type: scenario
domain: blockchain
path: blockchain/solidity
technique: erc20-fixed-price-buy-sell-mul-overflow-tradetrap
tags:
- blockchain
- solidity
- erc20
- integer-overflow
- multiplication-overflow
- tradetrap
- price
- cve-2018-12067
- token
- safemath
cve:
- CVE-2018-12067
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1315
  verified_at: '2026-12-16T00:05:31+08:00'
  notes: 已对照原文全篇与 4 张图逐张核对：Substratum 类合约 transfer 有 balanceOf[_to]+_value 溢出检查但 sell() 的 send(amount*sellPrice) 无检查、SEC 类合约 buy() 的 msg.value*buyPrice 无检查；图 01 双轨套利流程图（原文未实测，仅作变体标注）；图 02 MyAdvancedToken 源码与 totalSupply=100000；图 03 setPrices 输入 sellPrice=2^255+1；图 04 sell(2) 日志 args 2="2"、value="2"；原文未写 Solidity 版本，已把卡内『原文 0.4.x』改为『原文代码使用 throw 语法』的准确表述。dedup recommendation=new（相关卡均为 transferFrom 下溢等非同链）；两个 wikilink 目标存在；无 CTF/比赛名，无 sources 字段，domain=blockchain 与 path 第一段一致；无明确受影响版本区间，未 set-versions。
url: /docs/blockchain/solidity/blockchain-solidity-erc20-fixed-price-buy-sell-multiplication-overflow-tradetrap/
draft: false
kb_aliases:
- CVE-2018-12067
- TradeTrap 溢出
- sellPrice 乘法溢出
- buyPrice msg.value 溢出
- 代币买卖价格计算溢出
- ERC20 价格换算溢出
---

## 一句话结论

固定价 ERC20 代币合约（Substratum 类/MyAdvancedToken 风格）在 `sell()` 用 `msg.sender.send(amount * sellPrice)`、`buy()` 用 `amount = msg.value * buyPrice` 计算金额，旧版 Solidity（原文代码使用 `throw` 语法、未用 SafeMath，乘法不检查溢出）当 owner 把 `sellPrice` 设为 `2^255+1`（57896044618658097711785492504343953926634992332820282019728792003956564819969）时，`sell(2)` 的 `2 * sellPrice = 2^256+2` 回绕为 2，卖出 2 枚代币只收到 2 wei（原文实测日志 `value: 2`），buy 的乘法同理可导致高付出低入账。

## 原理

- **uint256 乘法回绕**：Solidity 0.8 之前 `*` 不检查溢出，结果对 2^256 取模。`2 * (2^255+1) = 2^256 + 2 ≡ 2`，于是 `send(amount * sellPrice)` 实际只转 2 wei。
- **合约只给 transfer 做了溢出检查**：`transfer()` 中有 `if (balanceOf[_to] + _value < balanceOf[_to]) throw;`，但 `sell()`、`buy()` 的价格换算完全没有同类校验，也没有使用 SafeMath。
- **sell 路径**：`function sell(uint256 amount)` 检查余额后执行 `balanceOf[this] += amount; balanceOf[msg.sender] -= amount; msg.sender.send(amount * sellPrice)`；amount 与 sellPrice 相乘缺少校验，极端 sellPrice（owner 可经 `setPrices(newSellPrice, newBuyPrice)` 任意设置）令乘积越过 2^256-1 回绕成极小值，卖家蒙受资金损失。
- **buy 路径**：`function buy() payable` 中 `amount = msg.value * buyPrice` 同样无溢出校验，随后 `balanceOf[msg.sender] += amount`；大量购买时乘积回绕到很小值，买家支付高额 msg.value 只得到少量代币。
- **危害**：这类“固定买卖价”合约把价格存在链上并由 owner 设置，价格换算溢出既让持有者在卖出时几乎收不到 ETH（原文：应得 `2*sellPrice` 却只得 2 wei），也让代币经济模型被破坏；极端价格一旦触及即可恶意或无意触发。
- **原文演示环境**：Remix + 测试账户 `0xca35b7d9…`，初始 totalSupply=100000，owner 调 `setPrices(57896044618658097711785492504343953926634992332820282019728792003956564819969, 100)`，再 `sell(2)`，日志 Transfer args `"2":"2"`、value `2 wei`。

## 触发条件

- 代币合约使用旧版 Solidity（原文代码使用 `throw` 语法、无默认溢出检查）且在金额计算处未用 SafeMath/未做范围校验；`transfer` 的溢出检查不能覆盖 `buy/sell` 的价格乘法。
- 合约内置固定 `buyPrice`/`sellPrice`（或可经 `setPrices` 等 onlyOwner 函数设置），并在 `sell()`/`buy()` 中以 `amount * sellPrice`、`msg.value * buyPrice` 计算 ETH/代币数量。
- 价格或数量可被设为使乘积超过 `2^256-1` 的极端值（恶意 owner，或单价/数量本身极大）。
- 合约账户有 ETH 余额、用户持有代币或愿意买入，交易才会产生实际资金效果。

## 利用步骤

1. 审计合约：搜索 `*` 乘法与 `sellPrice`/`buyPrice`/`amount`/`msg.value` 组合，确认 `transfer` 有溢出检查而 `sell`/`buy` 的价格换算没有、且没有 SafeMath。
2. 在 Remix 部署目标合约并初始化（如 totalSupply=100000）。
3. owner 调 `setPrices(newSellPrice=57896044618658097711785492504343953926634992332820282019728792003956564819969, newBuyPrice=100)` 设定极端卖价（2^255+1）。
4. 用户调用 `sell(2)`：`2*sellPrice=2^256+2` 回绕为 2，`msg.sender.send(2 wei)`。
5. 查看交易日志：Transfer 事件 args 2 为 `2`、value 为 `2 wei`（预期 `2*sellPrice`）；同理构造大 `msg.value` 触发 `buy()` 的 `msg.value*buyPrice` 溢出。
6. 影响评估与清理：记录受影响账户与损失；建议改为 SafeMath/0.8+、校验乘积上限。

## PoC

```solidity
// 脆弱点（固定价代币合约的 sell / buy）
function sell(uint256 amount) {
    if (balanceOf[msg.sender] < amount) throw;
    balanceOf[this] += amount;
    balanceOf[msg.sender] -= amount;
    if (!msg.sender.send(amount * sellPrice)) {   // 2 * (2^255+1) ≡ 2 → 只发 2 wei
        throw;
    } else {
        Transfer(msg.sender, this, amount);
    }
}

function buy() payable {
    uint amount = msg.value * buyPrice;           // 同样无溢出检查
    if (balanceOf[this] < amount) throw;
    balanceOf[msg.sender] += amount;
    balanceOf[this] -= amount;
    Transfer(this, msg.sender, amount);
}
```

```text
# Remix 调用记录（原文实测）
setPrices(57896044618658097711785492504343953926634992332820282019728792003956564819969, 100)
sell(2)
decoded input:  { "uint256 amount": "2" }
logs: Transfer args { "2": "2" }   value: 2 wei
# 期望：2 * sellPrice ≈ 1.1579e77 wei；实际：2 wei
```

## 变体与关联

- 关联：[[blockchain-solidity-integer-overflow-add-mul-transfer-mint]]（整数溢出造币族：加法/乘法/减法溢出，含“价格换算乘法溢出”变体方向）、[[web-generic-purchase-quantity-integer-overflow-price-wrap]]（Web 端订单金额乘法回绕的同类思路）。
- 变体：固定价设计还与外部市场形成双轨汇率——合约买价 < 市场卖价时“从合约买入→市场卖出”，合约卖价 > 市场买价时“市场买入→合约卖出”，价差存在即可循环套利抽走合约储备（原文仅作图示与思考、未实测，需真实市场流动性才成立）。
- 变体：同族合约的 `mintToken(target, mintedAmount) onlyOwner` 可无上限增发并计入 totalSupply，属中心化设计风险，会直接稀释币价。
- 边界：Solidity 0.8+ 或全部关键乘法使用 SafeMath/显式范围检查后溢出不成立；无 ETH 余额/流动性时资金危害有限。

## 检测与防御

- 检测/审计：静态分析（Slither/Mythril）定位未保护的乘法，尤其 `amount * price`、`msg.value * price`；核对 transfer 有检查但 buy/sell 漏检的差异；链上监控异常极端价格（如 2^255 量级）调用 setPrices、卖出交易实际转账仅数 wei、合约 ETH 异常流出。
- 防御：升级 Solidity 0.8+ 或所有算术改用 SafeMath；对价格设上下限并对乘积结果做范围校验；买卖价格改用 DEX/预言机而非 owner 手设；owner 权限多签 + timelock + 暂停开关；避免合约内置双轨价格导致套利。
