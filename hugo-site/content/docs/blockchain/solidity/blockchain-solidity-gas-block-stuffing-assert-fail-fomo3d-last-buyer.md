---
id: blockchain-solidity-gas-block-stuffing-assert-fail-fomo3d-last-buyer
title: Gas 堵塞攻击（Block Stuffing）锁定最后买家：用高 gas price、以 assert/INVALID 耗尽全部 gas 的失败交易占满区块，排挤竞争交易并赢走 Fomo3D 奖池
type: scenario
domain: blockchain
path: blockchain/solidity
technique: gas-block-stuffing-invalid-opcode-fail-tx-censorship
tags:
- blockchain
- ethereum
- evm
- solidity
- gas
- block-stuffing
- gas-price
- mev
- censorship
- gambling
- fomo3d
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-18'
verification:
  verified_by: V1365
  verified_at: '2026-12-18T14:48:40+08:00'
  notes: 已对照原文全文与 17 张截图核对：Fomo3D 奖池 10,469.660003123933104565 ETH（withdraw() 0x3ccfd60b，区块 6191962）、攻击合约 0x18e1b664c6a2e88b93c1b71f61cbf76a726b7801（创建者 0xa169df5ed3363cfc4c92ac96c6c5f2a42fccbf85）、calldata 0xb1e29c40+游戏合约地址、gas limit 400000/170000 且 GasUsed=GasLimit=100%、Bad instruction、gasPrice 约 501 Gwei、区块交易数 92/103 降至 3~7 笔均与截图一致；示意代码已标注非原文；原文未写受影响版本，未设版本；无来源/比赛名残留。
url: /docs/blockchain/solidity/blockchain-solidity-gas-block-stuffing-assert-fail-fomo3d-last-buyer/
draft: false
kb_aliases:
- Block Stuffing
- Gas 堵塞攻击
- 区块堵塞攻击
- 以太坊区块塞满
- 失败交易占满区块
- assert 耗尽 gas 阻塞打包
- Fomo3D 奖池攻击
- 最后一个购买者 堵塞
---

## 一句话结论

当合约的巨额头奖归属于「倒计时结束时最后一位操作者」时，攻击者不需要抢跑某一笔交易，而是直接买断区块空间：在截止前几分钟用攻击合约连续发出 gas price 远高于市场的必失败交易（如触发 `assert()` 的 INVALID 指令，gas 100% 被烧掉），矿工按 gas price 优先打包它们把每个区块的 gas 塞满，其他玩家续时/购买交易因报价更低而无法在倒计时归零前上链；倒计时结束，攻击者保持“最后一个购买者”身份调用 `withdraw()` 取走奖池（Fomo3D 实例：一轮 10,469.66 ETH，约 2200 万元）。

## 原理

- **以太坊出块与 gas 竞价**：约 14s 出一个块，一个区块能打包的交易总 gas 有上限（原文称当时一般约 8,000,000 gas）；矿工为收益最大化优先挑选 gas price / 手续费高的交易。
- **失败交易照样烧 gas、照样付手续费**：交易发起者自定 `gas limit` 与 `gas price`；执行失败（revert）会回滚状态，但已消耗 gas 对应的费用不退。Solidity 的 `assert()` 失败走 INVALID 指令，会消耗掉交易的全部剩余 gas（原文表述为“assert 允许交易失败且不回滚”——准确地说 INVALID 会回滚状态，但对攻击者而言关键效果相同：**交易虽然失败，仍按 100% gas limit 烧钱并买走区块空间**）。
- **攻击链**：攻击者（中奖钱包 0xa169df5e… 创建了攻击合约 0x18e1b664c6a2e88b93c1b71f61cbf76a726b7801）在倒计时最后 3 分钟持续、密集地发出目标为攻击合约的交易（截图显示 calldata 选择器 0xb1e29c40，首参即 Fomo3D 游戏合约地址，即合约内部再针对游戏合约执行会失败的调用路径）：gas price 约 500 Gwei（同期普通交易约 8~20 Gwei），gas limit 每笔 17 万~40 万；所有交易 `Gas Used = Gas Limit`（100%）、状态 `Fail`，报错 `Bad instruction`。
- **结果**：最后几个区块里几乎只剩该合约的交易（含 3、4、5、7 笔等个位数交易量的区块），三分钟内全网没有任何一笔与游戏相关的成功交易；其他玩家因 gas price 拼不过，续时交易无法被打包。倒计时归零时攻击者仍是最后买家，`withdraw()` 领走 48% 奖池 10,469.660003123933104565 ETH（区块 6191962，交易 0xe08a519c…）。攻击成本只是一段时间的 gas 费（单笔失败交易手续费一度达 2 ETH 量级，相对奖池可忽略）。
- **为什么成立**：游戏规则把全部收益押在“截止瞬间的最后交易者”上，而打包权由 gas 价拍卖决定、区块容量固定——只要攻击者的失败交易在 gas 价上压过所有竞争者并填满区块，就能在截止前把真实用户的交易“审查”掉。

## 触发条件

- 合约存在时间窗截止的独占收益条件：倒计时「最后一个购买者/最后一位参与者」获大奖池、末位竞拍、限时抢购等。
- 目标链按 gas price 竞价打包、区块 gas 上限固定且没有抗审查机制（典型公链普通 mempool）。
- 攻击者能在截止前持续发出足够多、gas price 足够高的交易占满每个区块；资金足以覆盖短时 gas 费（远小于奖池）。
- 竞争者的交易只是普通 mempool 交易，没有私有通道/直连矿工优先级；合约本身不设「随机结束时间」等反制。

## 利用步骤

1. 寻找以「最后操作者」决定巨额头奖的合约（倒计时 24h、每笔购买 +30s 的 Fomo3D 类资金盘游戏是典型）。
2. 部署攻击合约，准备一个**必定失败且耗尽全部 gas** 的执行路径（自身 `assert(false)`，或按截图中方式传入目标地址调用会触发 INVALID 的路径）。
3. 在倒计时进入尾声（本例最后 3 分钟）时，用多个 EOA 以高 gas price（约 500 Gwei）连续发出大量此类交易（gas limit 17 万~40 万，可并行 floods，不等回执）。
4. 矿工优先打包高 gas price 交易，每个区块被这些 100% 耗 gas 的失败交易填满，竞争者更低 gas price 的购买/续时交易无法上链。
5. 倒计时结束，攻击者仍是最后买家，调用 `withdraw()`（或领奖函数）取走奖池，并把盈利转出。

## PoC

原文无攻击合约源码/完整 PoC，只有链上交易与区块记录；以下为机制示意（非原文代码）。

```solidity
pragma solidity ^0.4.24;

// 机制示意（非原文代码）：每笔交易都以 INVALID 失败并烧掉全部 gas
contract BlockStuffer {
    function stuff(address game) external {
        // 可在此对 game 做一次必然 assert/INVALID 的调用，或直接自身 assert
        assert(false); // 编译为 INVALID (0xfe)，消耗全部剩余 gas
    }
}
```

```js
// 倒计时最后阶段：持续以远高于市场的 gas price 发送“必失败且耗满 gas”的交易
// （每笔都失败 + Gas Used = Gas Limit，靠 gas price 抢占打包权）
while (Date.now() < deadline - 0) {
  web3.eth.sendTransaction({
    from: attackerEoa,
    to: stufferContract,
    data: '0xb1e29c40' + gameAddress.slice(2).padStart(64, '0'), // 选择器 + 游戏合约地址（链上 calldata 形态）
    gas: 400000,
    gasPrice: web3.utils.toWei('500', 'gwei')
  }); // 不 await，并行撒交易
}
// 倒计时归零后调用领奖函数（Fomo3D 为 withdraw()，methodID 0x3ccfd60b）
```

## 变体与关联

- 关联：[[blockchain-solidity-frontrunning-gas-price-oracle-pending]]（同样利用 gas price 决定打包顺序，但那条是观察 pending 池后抢先执行单笔交易；本卡是持续堵塞整段区块空间做“审查”，即使看不到对手交易也能成立）。
- 变体：
  - 依靠 `assert()`/INVALID 或 out-of-gas 的失败交易烧满 gas（本卡形态）；本质上任何能消耗大量 gas 的交易都能用于塞块，失败交易只是不需要关心执行成功。
  - 在低手续费链/L2 上，堵塞成本更低，同类攻击更容易。
  - 与 gas 抢跑组合：先堵塞把窗口锁死，再在最后一刻发最高价的“最后买入”交易。
- 防御/缓解：
  - 不给“最后一位”单一确定性巨奖：随机化结束区块（基于未来区块哈希/VRF 抽取结束时刻）、多轮随机长度倒计时、奖池随时间衰减，抬高持续堵塞成本。
  - 抗审查：优先费拍卖 + private relay/直连打包者只能缓解单笔抢跑，不能根治定长窗口的堵塞；可对区块内“失败交易占比/单发送者占比”设惩罚或准入。
  - 设兜底规则：截止前若连续 N 个区块无正常用户交易或失败交易霸块，则本轮作废/重开或降低奖池。
- 边界：需要攻击者能在整个截止窗口持续支付高额 gas 费；若奖池较小或结束时间不可预测，攻击不划算。

## 检测与防御

- 链上监控：区块交易数突然骤降（本例从 92/103 笔掉到 3~7 笔）且几乎全部来自同一合约/同一创建者；大量 `gasUsed == gasLimit`、状态 Fail、报错 `Bad instruction`（INVALID）或 out-of-gas 的交易；gasPrice 异常高（~500 Gwei vs 同期 8~20 Gwei）；同一合约在短窗口内重复调用的失败交易簇。
- 防御：重复前述——随机化结束时刻（VRF/未来区块哈希）、多轮倒计时与奖池衰减、对霸块行为设作废/惩罚规则、对可疑攻击地址（关联创建者）做风控；合约设计上避免“全奖池押注最后一笔交易”。
