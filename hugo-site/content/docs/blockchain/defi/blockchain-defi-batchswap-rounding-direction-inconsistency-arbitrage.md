---
id: blockchain-defi-batchswap-rounding-direction-inconsistency-arbitrage
title: 批量兑换 batchSwap 中除法取整方向不一致：5 步 GIVEN_OUT 组合放大舍入误差，零本金抽干稳定币池
type: scenario
domain: blockchain
path: blockchain/defi
technique: batchswap-rounding-direction-mismatch-arbitrage
tags:
- blockchain
- solidity
- defi
- rounding
- amm
- arbitrage
- batch-swap
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1065
  verified_at: '2026-12-11T13:07:08+08:00'
  notes: 已对照原文0x06全文核对：invar/lpSup与lpSup/invar两个方向mathDivUp/mathDivDown混用产生舍入偏差、5步GIVEN_OUT（wrapped-LP、LP-main、LP-wrapped、main-wrapped、main-LP）串接放大、limits为2**255-1即type(int256).max、零本金重复9次抽走约90%，均与原文EXP一致
url: /docs/blockchain/defi/blockchain-defi-batchswap-rounding-direction-inconsistency-arbitrage/
draft: false
kb_aliases:
- Unstable Pool
- 取整方向不一致套利
- mathDivUp/mathDivDown 精度套利
- batchSwap 舍入攻击
- GIVEN_OUT 批量兑换
---

## 一句话结论

交换池对“代币→LP”和“LP→代币”使用不同方向的除法取整（`mathDivUp` / `mathDivDown`），同一不变量下两个方向存在系统性舍入偏差；攻击者在一次 `batchSwap(GIVEN_OUT)` 中用 5 个互相衔接的兑换步骤（wrapped→LP→main、LP→wrapped、main→wrapped、main→LP）让误差逐步放大并净赚，且批量结算只校验 limits 上限、不要求调用者预先持有输入代币，零本金即可反复把池中 90% 资产抽走。

## 原理

- **兑换比率**：池子维护不变量 `invar` 与 LP 供应量 `lpSup`。投入两种基础代币之一换 LP 时，比率约为 `invar / lpSup * delta`；投入 LP 换基础代币时约为 `lpSup / invar * delta`。
- **取整方向不一致**：不同代币/方向分别调用 `mathDivUp`（向上取整）与 `mathDivDown`（向下取整）。协议本应“收费向上、支付向下”，但两条路径混用后，某些方向的兑换对用户更有利，每步产生微小正收益（或等价地少付输入）。
- **batchSwap 放大**：`batchSwap` 按顺序执行多步兑换，每步基于上一句更新后的池余额计算；`SwapKind.GIVEN_OUT` 指定“输出数量”，输入由比率反算。把 5 步串成一条链（wrapped→LP、LP→main、LP→wrapped、main→wrapped、main→LP），可让每步的舍入偏差同向累积，最终净 delta 为正。
- **无需本金**：批量兑换在结束时才结算各资产 delta；`limits` 设为 `type(int256).max` 时不限制提取上限，也不要求调用者先持有输入代币，因此“空手”即可发起并带着池子资产离开。
- **重复执行**：单次 batch 只抽走一部分，重复 9 次可将池子约 90% 代币挪走，且 `getInvariant` 被显著压低。

## 触发条件

- 交换池支持批量兑换（batchSwap）与 GIVEN_OUT 模式，且对批量 delta 的 limits 校验允许负数（只给上限、不要求净投入）。
- 不同兑换路径的除法取整方向不一致（up/down 混用），且不存在统一的手续费抵消舍入差。
- 池内有可被抽走的流动性；合约不校验调用者输入代币余额是否足够覆盖正 delta（或结算顺序允许先取后补）。

## 利用步骤

1. 读池子三种资产余额与 `invar`、`lpSup`，确认取整偏差方向（可本地 fork 模拟）。
2. 构造 5 步 GIVEN_OUT 批量兑换，顺序为：wrapped→LP（大额）、LP→main（等于池内 main 余额）、LP→wrapped（略少于上一步）、main→wrapped（小额）、main→LP（大额收尾）。
3. 设置 `limits` 三项均为 `type(int256).max`，调用 `batchSwap(GIVEN_OUT, steps, address(this), limits)`。
4. 将得到的代币留在攻击合约；重复执行 batch（每次参数按池余额调整），直到池子资产降至目标比例。
5. 提取资产完成获利。

## PoC

```solidity
UnstablePool.BatchSwapStep[] memory swaps = new UnstablePool.BatchSwapStep[](5);
swaps[0] = UnstablePool.BatchSwapStep({assetInIndex: 2, assetOutIndex: 0, amount: 1.1e22});
swaps[1] = UnstablePool.BatchSwapStep({assetInIndex: 0, assetOutIndex: 1, amount: pool.getPoolBalance(1)});
swaps[2] = UnstablePool.BatchSwapStep({assetInIndex: 0, assetOutIndex: 2, amount: 1e22 - 9});
swaps[3] = UnstablePool.BatchSwapStep({assetInIndex: 1, assetOutIndex: 2, amount: 9});
swaps[4] = UnstablePool.BatchSwapStep({assetInIndex: 1, assetOutIndex: 0, amount: 99999999999999999999990});
int256[] memory limits = new int256[](3);
limits[0] = type(int256).max; limits[1] = type(int256).max; limits[2] = type(int256).max;
pool.batchSwap(UnstablePool.SwapKind.GIVEN_OUT, swaps, address(this), limits);
// 外层循环 9 次，每次按最新池余额重算参数
```

## 变体与关联

- 取整变体：`mulDivUp`/`mulDivDown` 混用、先乘后除/先除后乘、手续费向上取整但返还向下取整等，都可造成单向偏差；审计时把所有兑换公式列成表比对方向。
- 批量变体：把多步 GIVEN_IN 与 GIVEN_OUT 混合、利用 limits 只设上限、或利用结算顺序（先转出后补入）都能放大。
- 关联：[[blockchain-defi-amm-first-lp-inflation-donation-rounding]]（LP 通胀与取整吞没）、[[blockchain-defi-dex-spot-reserve-swap-drain]]（现货价格操纵抽池）、[[blockchain-defi-profit-splitter-amount-overwrite-underpay]]（金额覆盖少付）。
- 边界：全池统一取整方向、加合理手续费、batch 结算要求净 delta 非负（调用者必须足额支付输入）、或 GIVEN_OUT 时必须先校验余额，则套利空间消失。

## 检测与防御

- 统一舍入规则：协议永远“对用户不利”取整（收取向上、支付向下），并在测试中对所有兑换方向做不变量模糊测试（任意兑换序列后 LP 持有人价值不应上升）。
- batchSwap 结算要求调用者净投入 >= 0，或对负 delta 加严格上限与手续费。
- 监控：单个地址在同一交易内发起多步兑换且净提取资产、池子不变量在无外部价格变化时持续下降。
