---
id: blockchain-defi-create2-prefund-specialreceiver-whitelist-predictable-random-drain
title: CREATE2 预计算地址抢先转币破坏 specialReceiver 白名单 balanceOf==0 校验 + 可预测随机数增发，抽干 Uniswap V2 池
type: scenario
domain: blockchain
path: blockchain/defi
technique: create2-prefund-whitelist-balance-check-predictable-random-mint
tags:
- blockchain
- solidity
- defi
- create2
- randomness
- whitelist
- uniswap
- economic-attack
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1065
  verified_at: '2026-12-11T13:07:02+08:00'
  notes: 已对照原文0x05全文核对：_addSpecialReceiver以balanceOf==0为准入、lockStaking由TeamVault以CREATE2 salt=player部署可预计算、ICE/FIRE随机数keccak256(sender,receiver,timestamp,amount,nonce,prevBlockhash)%101&1可枚举、预埋代币破坏白名单后让储备FIRE腾出mint额度、Uniswap V2兑换抽池，均与原文一致
url: /docs/blockchain/defi/blockchain-defi-create2-prefund-specialreceiver-whitelist-predictable-random-drain/
draft: false
kb_aliases:
- Not a Very Lucky Token
- 白名单 balanceOf 校验绕过
- CREATE2 预埋代币
- 可预测随机数 ICE/FIRE
- TeamVault 储备燃烧增发
---

## 一句话结论

代币合约给“特殊接收者”加白名单时用 `balanceOf(user) == 0` 作为准入条件，而目标是稍后由 TeamVault 通过 `CREATE2`（salt=player）部署的质押合约、地址可预计算；攻击者先向该地址转 1 wei 让白名单添加失败，使 TeamVault 的巨额储备参与 ICE/FIRE 随机机制，再用可预测的 `keccak256(账户, 时间戳, 数量, nonce, blockhash)` 精心挑选转账数量让储备被 FIRE 燃烧、自己持续 ICE 增发，最后经 Uniswap V2 把增发代币换成 ETH 抽干池子。

## 原理

- **白名单准入缺陷**：`token.addSpecialReceiver(address(lockStaking), true)` 内部 `_addSpecialReceiver` 仅在 `balanceOf(_user) == 0` 时才把地址加入白名单（用于豁免 ICE/FIRE）。任何能在添加前向该地址转入代币的人都能阻止白名单生效。
- **地址可预测**：`lockStaking` 由 TeamVault 以 `CREATE2(salt = bytes32(player))` 部署，init code 与 deployer 固定，攻击者可离线 `computeCreate2Address` 得到未来地址并提前 `transfer(addr, 1e2)`。
- **随机数可预测**：`_transfer` 里的 ICE/FIRE 判定为 `keccak256(abi.encodePacked(sender, receiver, block.timestamp, amount, nonce, blockhash(block.number - 1))) % 101 & 1`，所有输入对攻击者可见/可控（nonce 读取自合约，blockhash 为上一块）；攻击者可对 `amount` 递减枚举出“结果为 ICE”的数量用于自己的转账，同样可选出让储备转账为 FIRE 的数量与时机。
- **约束被绕过**：ICE 数量受 `totalAmountMinted + pending <= totalAmountBurned` 限制；让 TeamVault 的储备先大量 FIRE（burn），就为攻击者腾出了 mint 额度，于是攻击者余额指数膨胀。
- **变现**：`openTrading` 把合约剩余代币注入 Uniswap V2 池，攻击者用增发代币在池中 `swapExactTokensForETH` 换走 ETH，达成“池子 ETH < 1 且攻击者 > 10 ETH”。
- 备注：原文指出该题 Uniswap 池未加入 specialReceiver，换出时仍可能触发 FIRE 导致交换失败，需要在兑换数量上继续枚举，属于题目设计瑕疵。

## 触发条件

- 代币对特殊接收者的白名单添加以 `balanceOf == 0` 判定且可被外部抢先转账破坏。
- 相关合约地址可由 CREATE2（或 CREATE）离线预计算。
- 随机数取自 block.timestamp/blockhash/公开余额等可预测值，且结果影响 mint/burn。
- 存在可被操纵的储备（TeamVault）与可兑换的 AMM 池（Uniswap V2）。

## 利用步骤

1. 读取 TeamVault 的部署参数（token 地址、salt=player），`computeCreate2Address` 得到未来 lockStaking 地址。
2. 在 `vault.release()` 之前向该地址转少量代币，使后续 `_addSpecialReceiver` 的 `balanceOf == 0` 校验失败（白名单未生效）。
3. 预先计算随机数：对候选 amount 判断 `(nonce_t % 101) & 1`，选出使目标转账为 FIRE 的数量与区块时机；`release()` 时 TeamVault 的代币转入 lockStaking 触发 FIRE，大量储备被 burn。
4. 在自己的账户对之间反复转账，按枚举出的 ICE 数量让每次 transfer 都 mint，余额指数增长。
5. 将增发代币 approve 给 Uniswap V2 Router/Pair，`swapExactTokensForETH` 换出 ETH，直到池中 ETH 余额低于目标值。

## PoC

```solidity
// 1) 预计算并预埋代币，破坏白名单
address computedLockStaking = vm.computeCreate2Address(
    bytes32(uint256(uint160(player))),
    keccak256(abi.encodePacked(type(LockStaking).creationCode, abi.encode(address(token), 12))),
    address(vault)
);
token.transfer(computedLockStaking, 1e2);

// 2) 枚举出让转账判定为 ICE 的 amount（status == true 为 ICE）
function getAmount(address _from, address _to, uint256 _max) public view returns (uint256) {
    uint256 amount = token.balanceOf(_from);
    if (_max != 0) amount = _max;
    while (amount > 0) {
        uint256 nonce_t = uint256(keccak256(abi.encodePacked(
            player, _to, block.timestamp, amount, token.nonce(), blockhash(block.number - 1))));
        if (((nonce_t % 101) & 1) == 0) return amount;
        amount -= 1;
    }
    revert("no answer");
}

// 3) 触发储备燃烧后对倒增发，最后 swapExactTokensForETH 抽池
vault.release();
token.transferFrom(player, helper, getAmount(player, helper, 0));
token.transferFrom(helper, player, getAmount(helper, player, 0));
```

## 变体与关联

- 白名单变体：任何“余额/持有量/地址非空”作为准入的校验都可被预埋代币、预计算地址或抢先调用破坏；CREATE 地址同样可按 deployer+nonce 预计算。
- 随机数变体：`blockhash(block.number-1)`、`block.timestamp`、可读余额、gasleft 等都可预测或可枚举，攻击者按条件筛选输入即可控制结果。
- 关联：[[blockchain-solidity-blockhash-prev-block-randomness-predict]]（blockhash 随机数同交易预测）、[[blockchain-solidity-airdrop-balance-zero-repeat-claim]]（余额为 0 判定的另一类滥用）、[[blockchain-defi-dex-spot-reserve-swap-drain]]（AMM 池现货抽干）。
- 边界：白名单添加改用“是否在部署时登记/是否官方合约白名单”而非余额判断、随机数改用 VRF/commit-reveal、或质押地址不可预计算时，该链失效。

## 检测与防御

- 不要用 `balanceOf == 0` 这类可被外部改动状态作为白名单准入；白名单应基于部署登记或治理授权。
- 随机数使用 Chainlink VRF 或 commit-reveal，禁止 blockhash/timestamp 直接决定资产增减。
- 检测：CREATE2 目标地址在部署前收到小额转账；代币转账数量呈“逐一下调试图命中随机结果”的模式；储备地址发生巨额 burn 后新账户快速增发。
