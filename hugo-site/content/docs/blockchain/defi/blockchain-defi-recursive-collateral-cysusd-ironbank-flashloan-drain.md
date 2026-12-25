---
id: blockchain-defi-recursive-collateral-cysusd-ironbank-flashloan-drain
title: DeFi 跨协议信用借空：闪电贷内循环 supply sUSD 铸 cySUSD 再按翻倍额度借回，放大抵押后借空 Iron Bank 资产（Cream Finance 2021-02 事件）
type: scenario
domain: blockchain
path: blockchain/defi
technique: defi-recursive-collateral-cysusd-ironbank-flashloan-drain
tags:
- blockchain
- defi
- flashloan
- lending-protocol
- collateral
- recursive-leverage
- iron-bank
- cream-finance
- ctokens
- economic-attack
cve: []
severity: high
confidence: low
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V936
  verified_at: '2026-11-17T23:58:36+08:00'
  notes: 已对照原文全文与 8 张图片核对：图01 Cream 官方称合约/市场正常、Future Fund 指向 Alpha 与 Iron Bank；02 交易列表 Alpha Homora V2 Exploiter 标记与 Tornado Cash 转移；03-07 Aave aUSDC 180万/两笔1000万闪电贷、Curve sUSD v2 兑换、Cream supply 铸 cySUSD（17.6万/96.4万/96.7万）与借款额翻倍（0.08→0.16→0.32→0.64；82→165→330→661→1321；以及 135万→271万→542万）；08 最终借出 13244.63 WETH/360.5万 USDC/564.7万 USDT/426.3万 DAI 与卡片一致。已修正两处：推文归属（Alpha/Iron Bank 侧为 Future Fund 说法）与翻倍序列中把 5,417,785 误写为 5,417。原文未给漏洞函数/代码与修复细节，卡内已注明根因按链上流水反推并保留 confidence low；事件有真实资金损失（最终危害已证明），非未打通，保留。日期按链上区块（118466xx，2021-02-13）与公开事实定为 2021，原文 2020 为笔误。无 affected_versions。
url: /docs/blockchain/defi/blockchain-defi-recursive-collateral-cysusd-ironbank-flashloan-drain/
draft: false
kb_aliases:
- Cream Finance 被盗事件
- Iron Bank 跨协议信用攻击
- cySUSD 递归抵押
- Alpha Homora V2 Exploiter
- 循环杠杆放大抵押品
- 闪电贷借空借贷池
- 零抵押跨协议贷款
---

## 一句话结论

2021 年 2 月 13 日的 Cream Finance / Iron Bank 盗币事件（约 3740 万美元）中，攻击者在 Aave 闪电贷内通过 Curve 把 USDC 换成 sUSD，反复执行“向 Cream 供应 sUSD 铸 cySUSD → 以 cySUSD 为抵押/信用再借 sUSD”循环，链上可见每轮借款额精确翻倍，等于借款没有被正常计入债务（文章称为零抵押跨协议贷款缺陷）；多笔交易累计出巨额 cySUSD 后，从 Cream/Iron Bank 借出 13244 WETH、360 万 USDC、564 万 USDT、426 万 DAI，偿还闪电贷并转出获利。

## 原理

- **资产与协议角色**：sUSD 是合成稳定币，cySUSD 是 Cream 上供应 sUSD 后得到的计息凭证（cToken 类）；Cream 的 Iron Bank 是面向协议间借贷的信用层，Alpha Homora 等杠杆协议可基于信用从中借款。链上交易被 Etherscan 标记为“Alpha Homora V2 Expl...”，攻击地址被标记为 Alpha Homora V2 Exploiter；Cream 官方称自身合约与市场经排查运行正常，Future Fund 则认为问题可能出在 Alpha 与 Iron Bank 侧。
- **自指抵押循环**：把 sUSD 存入 Cream 会铸造代表对池子债权的 cySUSD，再把 cySUSD 抵押借出 sUSD，等于用“对同一池子的债权”再借同一资产。若抵押率被设为接近 100%，循环会收敛到一个有限倍数；若跨协议信用记账没有把新借款计入头寸（或信用额度不随债务递减），每一轮都能借出与上一轮等额甚至翻倍的 sUSD，头寸就能在单笔交易内指数级放大——这正是链上截图呈现的规律：借款额 0.08→0.16→0.32→0.64 sUSD，82→165→330→661→1321 sUSD，另一笔 10M USDC 交易内则是 135 万→271 万→542 万 sUSD，每级约翻倍。
- **为什么零资本可放大**：放大所需资金全部来自闪电贷（Aave 的 aUSDC：180 万与两笔 1000 万 USDC）和循环借出的 sUSD，攻击者自有资金几乎为零；所有操作在同一笔交易内完成并归还闪电贷，风险窗口为零，只要协议允许循环，放大就受池子流动性而非攻击者资本限制。
- **最终借空**：累计的 cySUSD 在 Iron Bank 侧被识别为抵押/信用，攻击者用它借出 WETH、USDC、USDT、DAI 等真实资产；由于放大后的头寸远超真实抵押价值，借出即形成坏账，攻击者偿还闪电贷后把差额转出（交易列表可见后续向 Tornado Cash 转移 ETH 的记录）。
- **根因边界**：文章是交易流水式的复盘，没有给出 Iron Bank/Alpha Homora 合约中具体哪个函数漏检、信用额度如何配置，也没有修复细节；本卡按链上事实蒸馏“递归抵押 + 跨协议信用被放大借空”的攻击模式，具体缺陷需结合协议代码与事后报告验证，故 confidence 标 low。

## 触发条件

- 借贷协议（本案为 Cream/Iron Bank）允许在同一笔交易内反复 supply/borrow，且不禁止以同一市场的计息凭证（cySUSD）循环作为抵押/信用。
- 跨协议信用层对集成协议（本案链路涉及 Alpha Homora V2）的借款记账/额度存在缺陷：新借款没有正确计入债务，或信用额度未按债务递减，使循环借款可以翻倍增长。
- 目标池子持有足量可借资产（WETH/USDC/USDT/DAI），且攻击者可获得闪电贷（Aave）与兑换通道（Curve sUSD v2）。
- 协议没有同一交易内的循环次数限制、健康度实时检查、供应/借款冷却或异常检测。

## 利用步骤

1. 从 Aave 借出闪电贷（aUSDC），经 Curve.fi sUSD v2 把 USDC 换成 sUSD。
2. 把 sUSD 存入 Cream 铸 cySUSD；以 cySUSD 为抵押/信用借出 sUSD（链上每轮借款额翻倍），再存入铸更多 cySUSD，反复循环。
3. 重复上述操作并配合多笔闪电贷交易：借入 180 万 USDC、1000 万 USDC、1000 万 USDC 逐次扩大循环，累计出远超本金的 cySUSD（交易中可见单笔铸出 17.6 万、96 万 cySUSD 等记录）。
4. cySUSD 头寸足够大后，向 Cream/Iron Bank 借出目标资产：13244.63 WETH（约 2412 万美元）、3,605,354 USDC、5,647,242 USDT、4,263,138 DAI。
5. 在同一笔交易内偿还 Aave 闪电贷，剩余资产留在攻击者控制的合约地址，随后分散/混币转出（交易列表出现向 Tornado Cash 的 ETH 转移）。

## PoC

无合约代码 PoC；链上 6 笔交易即完整攻击的 PoC。核心流程伪代码：

```text
flashLoan(USDC):                        # Aave
  sUSD = curveSwap(USDC -> sUSD)
  repeat N:                             # 借款额逐轮翻倍
    cySUSD = cream.supply(sUSD)         # mint cToken
    sUSD   = cream.borrow(against=cySUSD)
  borrow(WETH, USDC, USDT, DAI)         # 以放大后的 cySUSD 头寸借空 Iron Bank
  repayFlashLoan()
```

攻击交易的关键金额（链上浏览器可见）：闪电贷 1,800,000 / 10,000,000 USDC；最终借出 13,244.63033176254575401 WETH、3,605,354.889525 USDC、5,647,242.107646 USDT、4,263,138.929122643119834654 DAI。

## 变体与关联

- 变体：任何“计息凭证/存款凭证可作为抵押、且凭证本身代表同一池子债权”的借贷/聚合器组合，都可能出现递归抵押；跨协议信用（信用额度、无抵押借款接口）是放大器的常见落点。
- 关联：[[blockchain-defi-amm-first-lp-inflation-donation-rounding]]（经济攻击中利用定价/取整缺陷抽干池子）、[[blockchain-defi-dex-spot-reserve-swap-drain]]（现货储备操纵抽池）、[[blockchain-move-flashloan-receipt-type-confusion]]（闪电贷回调凭证类型混淆，借贷协议的相邻攻击面）。
- 边界：本卡根因细节来自交易流反推，与 Alpha Homora V2 的具体合约缺陷相关的结论需以事后报告/代码审计核实。

## 检测与防御

- 防御：对同一交易内的 supply/borrow 循环设置限制与健康度实时检查；禁止同一市场计息凭证作为本市场借款抵押（或给极低抵押率/上限）；跨协议信用额度只授予经审计合约、按债务实时递减并设置单笔/总额上限；引入闪电贷检测、价格与供应变化熔断；对集成协议做交叉审计。
- 检测：监控同一 tx 内同一用户反复 supply/borrow 同一资产、借款额呈翻倍序列、cToken 供应量短时激增后立即大额借出；Iron Bank 信用账户债务与抵押物增长不一致；异常大额借出后的混币/跨链转移。
- 注意：复现此类攻击需在测试网/分叉环境进行，主网操作会造成实际资金损失并涉及法律风险。
