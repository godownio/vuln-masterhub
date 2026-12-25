---
id: blockchain-solidity-transient-storage-midcall-reentrant-config-reuse
title: Solidity Transient Storage 可组合性陷阱：tstore 配置在外部调用期间未清除，被攻击者合约重入复用（tokemak redeemWithRoutes 案例）
type: scenario
domain: blockchain
path: blockchain/solidity
technique: transient-storage-midcall-reentrant-config-reuse
tags:
- blockchain
- solidity
- evm
- transient-storage
- eip-1153
- reentrancy
- defi
- tokens
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1060
  verified_at: '2026-12-11T03:15:27+08:00'
  notes: 已对照原文全文核对；TSTORE/TLOAD语义、initTransientSwap设置customRoutes后经用户可控vault.redeem中途重入、exitTransientSwap前复用、previewRedeem经swapForQuote受恶意路由影响、Aave闪电贷+100轮deposit/redeem循环均与原文一致；完整EXP未本地执行，卡内为回调骨架；三张关联卡均存在
url: /docs/blockchain/solidity/blockchain-solidity-transient-storage-midcall-reentrant-config-reuse/
draft: false
kb_aliases:
- EIP-1153 安全
- TSTORE/TLOAD 漏洞
- transient storage 可组合性
- tstore 重入复用
- tokemak redeemWithRoutes
- tokemak
---

## 一句话结论

Solidity 0.8.24+ 的 transient storage（EIP-1153 的 `TSTORE/TLOAD`）只在同一交易内有效且跨内部调用保持；若合约先用 `tstore` 写入安全敏感配置（如 swap 路由）、随后调用用户可控的外部合约、最后才 `tstore(0)` 清除，那么攻击者可在被调用的合约里“中途重入”，在配置仍生效时消费该 transient 值——tokemak 案例中攻击者把 vault 参数设成自己的合约，在 `redeemWithRoutes` 清除 customRoutes 之前调用 router，用恶意 swap 池放大 `totalAssets`，配合闪电贷与 LFGStaker 的份额换算循环套利抽干资金。

## 原理

- **Transient storage 语义**：EVM 新增 `TSTORE/TLOAD`，键值存储，交易结束清零，gas 低于 storage；Solidity 0.8.24 起可用 assembly 访问，0.8.28 起有 `transient` 关键字。它既不是跨交易状态，也不是函数局部变量——在同一交易的所有内部/外部调用之间共享。
- **两类组合性风险**：
  1. 跨交易不保留：用 transient 存“下一次调用要用的配置”会因交易结束清零而失效（原博客 `MulService` 示例连续交易输出 0），属于逻辑正确性问题；
  2. 同交易内被复用：设置后到清除前的整段时间里，任何被调用的合约都能读取/消费该配置。即使函数末尾正确 `tstore(0)`，只要中间存在对攻击者可控地址的外部调用，攻击者就能“提前”使用它。
- **tokemak 案例链路**：`AutopilotRouter.redeemWithRoutes` 先 `swapRouter.initTransientSwap(customRoutes)` 把用户传入的路由写入 transient，再 `vault.redeem(...)`，最后 `swapRouter.exitTransientSwap` 清除。`vault` 参数由调用者随意指定且 router 不校验其代码；攻击者传自己的合约，在 `redeem()` 执行时 customRoutes 仍未被清除，于是可以再次调用 router 的兑换逻辑，让 `previewRedeem → _withdrawAssets → swapForQuote → _swapForQuoteUserRoute` 使用攻击者指定的 `fromToken/toToken/target`（target 为攻击合约，任意汇率）完成 swap，从而人为抬高/压低 `totalAssets`。
- **放大闭环**：`LFGStaker.totalAssets()` 依赖 `autoETH.previewRedeem(balanceOf(this))`，而 previewRedeem 的估值受上述 swap 路由影响。攻击者用 Aave 闪电贷借 WETH → 通过 router 存入 autoETH → 在自定义 vault 回调中先用“低价 totalAssets” `lfg.deposit` 铸更多 LFGS 份额，再用“高价 totalAssets” `lfg.redeem` 取回更多 autoETH → 解出 WETH 还款，循环多轮（示例 100 轮、中途调整 deposit 金额）耗尽 LFGStaker 初始资产。
- **为什么成立**：transient 配置的生命周期覆盖了整个外部调用窗口，而代码只保证“函数末尾清除”；安全假设“清除前不会有人读它”在存在攻击者合约回调时不成立。

## 触发条件

- 合约使用 Solidity 0.8.24+ 与 `tstore/tload`（或 0.8.28+ 的 `transient`）保存配置/开关/路由等安全敏感值。
- 设置 transient 值之后、清除之前，存在对用户可控地址的外部调用（`call`、回调、参数传入的合约）。
- 被调用的逻辑（如 router 的 swap、oracle 读取、权限判断）在后续调用中读取该 transient 值。
- 攻击者能构造恶意被调合约并控制其行为；有闪电贷等资金放大手段。

## 利用步骤

1. 审计所有 `tstore` 写入点，画出“写入 → 外部调用 → 清除”的时间线，找出外部调用发生在清除之前的路径。
2. 确认外部调用的目标地址是否由调用者控制（参数传入的合作方合约、vault、池子、hook 等）。
3. 部署攻击合约，实现被调用的同名接口（如 `redeem(uint256,address,address)`），在回调内执行“消费 transient 配置”的调用。
4. 构造恶意参数（如 swap 的 fromToken/toToken/target 指向攻击合约，任意汇率），让依赖该配置的估值/兑换逻辑按攻击者意愿返回。
5. 用闪电贷放大资金，围绕“低估值存入、高估值取出”设计循环（如本例 deposit/redeem LFGS 100 轮），直到目标合约资产被抽干。
6. 归还闪电贷，获利。

## PoC

```solidity
// 攻击合约核心：被 router 当作 vault 回调时，customRoutes 仍处于生效状态
contract Attack is IFlashLoanReceiver {
    function executeOperation(...) external returns (bool) {
        // 1) 闪电贷 WETH -> 通过 router 存入 autoETH
        IERC20(weth).transfer(address(autoRouter), depositAmount);
        autoRouter.depositBalance(IAutopool(autoETH), address(this), 0);

        // 2) 自定义路由：fromToken=目标池代币, toToken=WETH, target=攻击合约（任意汇率）
        ISwapRouterV2.UserSwapData[] memory routes = new ISwapRouterV2.UserSwapData[](1);
        routes[0] = ISwapRouterV2.UserSwapData(fromToken, weth, address(this), "hacked");

        // 3) 以攻击合约作为 vault 调 redeemWithRoutes：initTransientSwap 后回调本合约 redeem()
        hacked = false;
        autoRouter.redeemWithRoutes(IAutopool(address(this)), address(this), 0, 0, routes);
        hacked = true;
        autoRouter.redeemWithRoutes(IAutopool(address(this)), address(this), 0, 0, routes);
        // 4) 解 autoETH、还闪电贷，循环由外层脚本控制
        return true;
    }

    function redeem(uint256, address, address) external returns (uint256) {
        if (!hacked) {
            IERC20(autoETH).approve(address(lfg), type(uint256).max);
            lfg.deposit(IERC20(autoETH).balanceOf(address(this)));   // 低估值时存入
        } else {
            lfg.redeem(IERC20(lfg).balanceOf(address(this)));        // 高估值时取出
        }
    }
}
```

## 变体与关联

- 变体：transient 保存的可能是“是否已验证/是否白名单/手续费率/重入锁”等，任何在清除前可被回调读取的 transient 值都可尝试类似复用；用作重入锁时注意锁的设置/清除必须包住所有外部调用。
- 变体：即使用 0.8.28 的 `transient` 关键字声明变量，语义相同；编译器版本不改变生命周期。
- 关联：[[blockchain-solidity-cross-function-readonly-reentrancy-lock-bypass-stale-state]]（跨函数只读重入与陈旧状态）、[[blockchain-defi-recursive-collateral-cysusd-ironbank-flashloan-drain]]（闪电贷+估值操纵抽干）、[[blockchain-defi-dex-spot-reserve-swap-drain]]（可操控 swap 池影响估值）。
- 差异：本卡的核心不是普通重入，而是“安全敏感配置存放在 transient，且在外部调用窗口内被重入消费”，强调 transient 生命周期 = 交易，而非函数。

## 检测与防御

- 把 transient 配置的生命周期缩到最小：在发起任何外部调用前先 `tload` 到 memory/局部变量，或先清除再调用；不要跨外部调用保留可被读取的 transient 状态。
- 对用户可控的外部调用目标做白名单/代码哈希校验，避免让攻击者合约在配置生效窗口内执行。
- 估值/兑换逻辑不要依赖调用方可控的路由或池子；使用 TWAP/多源预言机并限制单笔价格影响。
- 检测：审计 `tstore` 与外部调用的先后顺序；fuzz 回调路径下 `tload` 的取值；监控同交易内对同一合约的循环 deposit/redeem 与异常估值变化。
