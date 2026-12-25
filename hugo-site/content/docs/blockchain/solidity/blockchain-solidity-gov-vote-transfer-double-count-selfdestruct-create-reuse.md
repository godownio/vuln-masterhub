---
id: blockchain-solidity-gov-vote-transfer-double-count-selfdestruct-create-reuse
title: 治理投票按当前持仓重复计票 + selfdestruct 重建复用 CREATE 地址：夺回锁定在旧 Burner 地址的 ERC20
type: scenario
domain: blockchain
path: blockchain/solidity
technique: gov-vote-transfer-double-count-selfdestruct-address-reuse
tags:
- blockchain
- solidity
- defi
- governance
- voting
- selfdestruct
- create2
- uups
- proxy
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1065
  verified_at: '2026-12-11T13:06:17+08:00'
  notes: 已对照原文0x00全文核对：HexensCoin不锁仓转账后重复委托刷票、burn将Diamond转入new Burner后selfdestruct、升级需合约Diamond余额为0、CREATE2重建代理后initialize夺权、重建Vault nonce重置使new Burner命中旧地址取回代币均与原文EXP一致；原文注明Cancun下selfdestruct后同址CREATE2受EIP-6780限制，卡已如实记录
url: /docs/blockchain/solidity/blockchain-solidity-gov-vote-transfer-double-count-selfdestruct-create-reuse/
draft: false
kb_aliases:
- Diamond Heist
- 治理投票重复计票
- selfdestruct 重建合约
- CREATE 地址复用
- UUPS 代理重建 initialize 夺权
- Burner 地址代币找回
---

## 一句话结论

治理系统只按“当前持仓/委托权重”计票且投票时不锁仓，把同一批代币分散到多个账户再分别委托即可让票数重复累加越过阈值；随后利用 Vault 代理可 `selfdestruct` 重建、`CREATE2` 地址确定且新代理未初始化，在同一地址重部署后调用 `initialize` 成为 owner，并让重建后的 Vault 用重置的 nonce 再次 `new Burner()` 命中旧 Burner 地址，把此前转给旧 Burner 的 ERC20 全部转走。

## 原理

- **计票缺陷**：`governanceCall` 用 `hexensCoin.getCurrentVotes(msg.sender) >= AUTHORITY_THRESHOLD` 判权限，而投票权重来自当前持仓/委托，没有锁仓、快照或消耗；把 10,000 代币转给 10 个 helper，每个 helper 各自 `delegate(player)`，同一批代币在同一时刻被 10 个账户分别计权，票数 10 倍放大到 100,000。
- **转移而非销毁**：拿到治理权后调用 `burn(diamond, 31337)`：`new Burner()`、把 Diamond 转入 Burner 地址、再 `burner.destruct()`。selfdestruct 只销毁 Burner 的代码与存储，ERC20 的余额记录在 Diamond 合约里，仍挂在 Burner 地址上。
- **升级前置条件被满足**：`_authorizeUpgrade` 要求 `IERC20(diamond).balanceOf(address(this)) == 0`，Diamond 已转出，因此可 `upgradeTo(恶意实现)`。
- **代理重建**：Vault 由 `ERC1967Proxy` + `CREATE2(salt)` 部署，地址可预计算；对代理调用 `destruct()` 使其 selfdestruct 后，再用工厂 `createVault(同一 salt)` 在同一地址重建代理（EIP-6780/Cancun 之前允许；文章特别注明该题在 Cancun 下 selfdestruct 后不允许同址 CREATE2，属环境 hardfork 配置问题）。
- **initialize 夺权**：重建出的新代理未初始化，攻击者直接 `initialize(diamond, coin)` 把自己设为 owner，此后无需再刷票。
- **地址复用取币**：把实现升级为恶意版后调用 `hack()`，其中 `new Burner()` 的部署地址由“deployer 地址 + nonce”决定；重建后的 Vault 合约账户 nonce 已随 selfdestruct 清零，因此新 Burner 恰好落在旧 Burner 的地址上，`NewBurner.hack` 把该地址上残留的 Diamond 转给 player。

## 触发条件

- 治理权重按当前余额/委托实时计算，投票后不锁仓、不快照、不消耗。
- 治理可调用特权函数把目标资产转出，且资产的销毁/转移不改变其在原地址的可回收性（ERC20 余额随地址保留）。
- 代理使用 CREATE2 部署且地址可复现，代理可 selfdestruct 并在同址重建（非 Cancun/EIP-6780 环境，或使用 CREATE/CREATE2 重建的非代理合约）。
- 重建后的代理/合约未被原子初始化，`initialize` 可被外部调用。

## 利用步骤

1. 用 `claim` 领取代币后，把代币拆给 N 个 helper，每个 helper `delegate(attacker)`，凑够治理阈值。
2. `governanceCall(burn(diamond, amount))` 把目标 ERC20 转入新建的 Burner，并触发其 selfdestruct（代币余额留在 Burner 地址）。
3. `upgradeTo(NewVault)` 更换实现（此时合约内 Diamond 余额为 0，满足升级校验）。
4. 调用代理的 `destruct()` 自毁；用工厂以同一 salt `CREATE2` 重建代理到原地址。
5. 对新代理调用 `initialize` 成为 owner，再 `upgradeTo` 恶意实现。
6. 调用恶意实现的 `hack()`：`new Burner()` 因 nonce 重置落在旧地址，把旧地址上的 ERC20 全部转给攻击者。

## PoC

```solidity
// 1) 票数重复累加：同一批代币分给多个 helper 分别委托
for (uint256 i = 0; i < 10; i++) {
    coin.transfer(helpers[i], 10_000 ether);
    Helper(helpers[i]).delegateVote(address(coin), player);
}
// 2) 转走 Diamond 并自毁 Burner
vault.governanceCall(abi.encodeWithSignature("burn(address,uint256)", address(diamond), 31337));
// 3) 升级实现 -> 自毁代理 -> 同 salt 重建 -> initialize 夺权
newVault = new NewVault();
vault.governanceCall(abi.encodeWithSignature("upgradeTo(address)", address(newVault)));
(bool ok,) = address(vault).call(abi.encodeWithSignature("destruct()"));
newVault = new NewVault();
vault = vaultFactory.createVault(keccak256("固定 salt"));
vault.initialize(address(diamond), address(coin));
// 4) 恶意实现里 new Burner() 命中旧地址，取回 Diamond
vault.governanceCall(abi.encodeWithSignature("upgradeTo(address)", address(newVault)));
(success,) = address(vault).call(abi.encodeWithSignature("hack(address)", address(player)));
```

## 变体与关联

- 治理变体：不锁仓的投票代币可在任意多个地址间流转重复计权；快照型（ERC20Votes checkpoint）可改用“委托环/自委托+转账”测试，但本文场景是无快照实时余额。
- 重建变体：不限于代理，任何 CREATE2 部署且可 selfdestruct 的合约都能同址重建；EIP-6780 之后 selfdestruct 不再删除账户代码，同址重部署失效，需改用“未初始化合约/逻辑缺陷”方向。
- 关联：[[blockchain-solidity-create-address-precompute-public-selfdestruct]]（CREATE 地址预计算 + selfdestruct）、[[blockchain-solidity-uninitialized-uups-proxy-initialize-frontrun]]（未初始化代理 initialize 夺权）、[[blockchain-solidity-selfdestruct-force-eth-bypass-receive]]（selfdestruct 强制转账）。
- 边界：治理投票若使用锁仓+快照、代理工厂在部署交易内原子初始化、或运行在 Cancun+ 环境，该链即断裂。

## 检测与防御

- 治理：投票权重用 ERC20Votes 快照或锁仓凭证，投票期间锁定；阈值按快照历史值判定，不接受实时余额。
- 代理：工厂部署时在同一笔交易内完成 initialize；禁止代理合约暴露可被外部调用的 selfdestruct；升级授权不要依赖“合约自身代币余额”这类可被转走的状态。
- 检测：同一批代币在多个地址间快速流转后集中 delegate；治理提案伴随代理实现更换与 initialize 调用；CREATE2 地址被自毁后迅速重建。
