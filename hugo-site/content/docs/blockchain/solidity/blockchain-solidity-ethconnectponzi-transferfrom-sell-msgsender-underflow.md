---
id: blockchain-solidity-ethconnectponzi-transferfrom-sell-msgsender-underflow
title: EthConnectPonzi 庞氏代币 sell() 扣错账户下溢：transferFrom 的 _to 填合约地址时进入 sell(_value) 却扣 msg.sender（被授权者 B）的 balanceOfOld 而非 _from，B 余额从 0 下溢成 2^256-1
type: scenario
domain: blockchain
path: blockchain/solidity
technique: ethconnectponzi-transferfrom-sell-msgsender-wrong-account-underflow
tags:
- blockchain
- solidity
- ethereum
- underflow
- transferfrom
- msg-sender
- erc20
- defi
- ponzi
- uint256
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1358
  verified_at: '2026-12-17T11:15:00+08:00'
  notes: 已对照原文全文与全部 9 张图片核对：合约源码 pragma ^0.4.19（transferFrom→transferTokens 的 _to==address(this)→sell 内 balanceOfOld[msg.sender] -= amount）、img01 流程图、img02 部署（0xbbf289d846208c16edc8474705c748aff07732db）、img03 approve(B,1)、img04/05 A=0x14723a09acff6d2a60dcdf7aa4aff308fddc160c fund value=5 ether、img06 balanceOf(B)=0、img07 B 调 transferFrom(A, 合约, 1)、img08 balanceOf(B)=115792089237316195423570985008687907853269984665640564039457584007913129639935（2^256-1）、img09 真实合约 0x1c98eea5fe5e15d77feeabc0dfcfad32314fd481 余额 1 wei / 298 txns，均与卡片一致；原文未写受影响版本（合约自身源码 pragma ^0.4.19），未设 affected_versions 正确；dedup 无 duplicate（其余 transferFrom 下溢卡为不同函数/不同错位方向），非重复；未实测复现（卡片『可继续卖出/提币掏空』为基于下溢状态的推论，原文仅演示到余额 2^256-1）。
url: /docs/blockchain/solidity/blockchain-solidity-ethconnectponzi-transferfrom-sell-msgsender-underflow/
draft: false
kb_aliases:
- EthConnectPonzi 下溢
- ETHX 庞氏代币漏洞
- sell 扣错账户
- transferFrom 转入合约地址触发 sell
- balanceOfOld[msg.sender] 下溢
- 被授权者余额溢出
- 庞氏代币合约漏洞
- transferFrom 下溢成 2^256-1
---

## 一句话结论

EthConnectPonzi（`ETHCONNECTx`/ETHX，`pragma solidity ^0.4.19` 无 SafeMath）中，被 A 授权过的 B 调 `transferFrom(A, 合约地址, 1)`，`transferTokens` 因 `_to == address(this)` 进入 `sell(_value)`，而 `sell` 扣的是 `balanceOfOld[msg.sender]`（即 B 自己的余额）而不是 `_from`（A）——B 余额 0 − 1 下溢回绕成 `2^256 - 1`，凭空成为巨鲸，可继续卖出/提币掏空合约。

## 原理

- 脆弱链路：`transferFrom(_from,_to,_value)` 校验 allowance 后调 `transferTokens(_from,_to,_value)`；`transferTokens` 里若 `_to == address(this)` 则 `sell(_value)`；`sell(amount)` 里写的是 `balanceOfOld[msg.sender] -= amount;`（本应是 `balanceOfOld[_from]`）。
- 调用者是 B、`_from` 是 A 时 `msg.sender == B`：B 的 `balanceOfOld` 从 0 减 1，Solidity 0.4.x 的 uint256 减法不检查下溢，回绕成 `2^256 - 1`（原文截图读数 `115792089237316195423570985008687907853269984665640564039457584007913129639935`）。
- `sell` 里同时还有 `totalSupply -= amount;`（按 amount 正常减）与 `payoutDiff = earningsPerShare * amount + numEthers * PRECISION; payouts[msg.sender] -= payoutDiff; totalPayouts -= payoutDiff;`（同样按 msg.sender 记账，与「B 变成巨鲸」一致）。
- 前提：A 有份额（演示中 A 先 `fund()` 打 5 ether 买入成为股东），A 给 B `approve(B, 1)`；B 自身余额为 0 即可。
- 之后 B 可用 `sellMyTokensDaddy()`/`transfer(B, 合约地址, …)`/`withdraw()` 等把 `2^256-1` 的份额变现或提分红，抽走合约 ETH（原文称该真实合约之后只剩 1 wei）。
- 根因归类：代表他人操作的函数（transferFrom）把状态扣减对象写成 `msg.sender` 而不是 `_from`——「检查用 _from、扣减用 msg.sender」的对象错位，叠加 0.4.x 无 SafeMath 的下溢。
- 背景（原文所述）：该合约是庞氏式博彩代币——`fund()` 收 10% 手续费（注释写 5% 但代码 `/10`）、按持币份额把手续费分给老股东（`earningsPerShare`），老用户只能靠新用户不断加入的分红回本。

## 触发条件

- 合约是 Solidity <0.8 / 未用 SafeMath 的旧版代币（本样本 `pragma solidity ^0.4.19`），存在 `transferFrom → transferTokens(_from, address(this), v) → sell(v)` 链路，且 `sell` 用 `msg.sender` 扣 `balanceOfOld`。
- 任意账户 A 持有 `balanceOfOld` ≥ v（买过币），并已 `approve(B, ≥v)` 授权攻击者 B。
- 攻击者 B 自身余额为 0（或 < v）——下溢被回绕的对象就是 B。
- 原文在 Remix（JavaScript VM）本地复现；真实合约 `0x1c98eea5fe5e15d77feeabc0dfcfad32314fd481` 已被利用（余额 1 wei，298 笔交易）。

## 利用步骤

1. 找有余额的地址 A（或自己先用少量 ETH 调 `fund()` 买入成为股东），B 为攻击者地址。
2. A 调 `approve(B, 1)`（授权 1 个份额就够）。
3. B 调 `transferFrom(A, 合约地址, 1)`——`_to` 必须填合约地址本身，才会进 `transferTokens` 的 `_to == address(this)` → `sell(1)` 分支。
4. 查 `balanceOf(B)`：0 下溢成 `2^256 - 1`。
5. B 用 `sellMyTokensDaddy()`（把余额转回合约触发 sell）/`withdraw()` 把巨额份额换成 ETH 分红，或 `transfer` 给别人，掏空合约。
6. 本地复现（Remix）：部署 EthConnectPonzi（0xbbf289…32db）；A＝0x14723a09…c160c 调 `fund()` value=5 ether；A `approve(0x4b0897b0…d2db, 1)`；切 B 调 `transferFrom(0x1472…c160c, 0xbbf289…32db, 1)`；`balanceOf(B)` 读回 115792…9935。

## PoC

```solidity
// 关键缺陷（EthConnectPonzi，Solidity ^0.4.19，无 SafeMath）
function transferFrom(address _from, address _to, uint256 _value) public {
    var _allowance = allowance[_from][msg.sender];
    if (_allowance < _value) revert();
    allowance[_from][msg.sender] = _allowance - _value;
    transferTokens(_from, _to, _value);
}

function transferTokens(address _from, address _to, uint256 _value) internal {
    if (balanceOfOld[_from] < _value) revert();
    if (_to == address(this)) {
        sell(_value);                 // _to 为合约地址 → 进入 sell
    } else { ... }
    Transfer(_from, _to, _value);
}

function sell(uint256 amount) internal {
    var numEthers = getEtherForTokens(amount);
    totalSupply -= amount;
    balanceOfOld[msg.sender] -= amount;   // BUG：扣的是 msg.sender，应为 _from
    var payoutDiff = (int256) (earningsPerShare * amount + (numEthers * PRECISION));
    payouts[msg.sender] -= payoutDiff;
    totalPayouts -= payoutDiff;
}
```

```text
# Remix 复现参数（JavaScript VM）
A = 0x14723a09acff6d2a60dcdf7aa4aff308fddc160c   # fund() value=5 ether；approve(B, 1)
B = 0x4b0897b0513fdc7c541b6d9d7e929c4e5364d2db   # transferFrom(A, 0xbbf289d846208c16edc8474705c748aff07732db, 1)
balanceOf(B) 之前 = 0
balanceOf(B) 之后 = 115792089237316195423570985008687907853269984665640564039457584007913129639935  # 2^256 - 1
```

## 变体与关联

- 同族「检查/扣减对象错位」：[[blockchain-solidity-transferfrom-check-update-mismatch-underflow]]（检查 msg.sender、扣减 _from）、[[blockchain-solidity-transferfrom-allowance-key-mismatch-drain]]；本卡是 `sell()` 内部把扣减对象写成 `msg.sender` 而非 `_from`（方向相反）。
- 同族下溢：[[blockchain-solidity-transfer-underflow-balance-wrap]]、[[blockchain-solidity-daysbank-transfer2-underflow-bootstrap-two-account]]、[[blockchain-solidity-minttoken-add-overflow-balance-totalsupply-wrap]]。
- 同合约族（买卖定价/手续费分红）：[[blockchain-solidity-erc20-fixed-price-buy-sell-multiplication-overflow-tradetrap]]。
- 变体：凡是「把 `transfer(_to = 合约地址, v)` 视作卖」、且 `sell` 依赖 `msg.sender` 而入口是 `transferFrom(_from→合约)` 的代币，都有同型问题。

## 检测与防御

- 审计：凡「sell/burn 类内部函数」里读 `msg.sender` 的地方，核对是否本该用 `_from` 参数；重点看 `transferFrom → transferTokens → sell/burn` 的 `_to == address(this)` 分支。
- 防御：`sell` 用 `balanceOfOld[_from]` 扣（或把 `_from` 显式传参）；用 SafeMath 或 Solidity ≥0.8 的内建溢出检查；`transferFrom` 校验 allowance 后再转合约。
- 检测（链上）：余额接近 2^256 的异常账户；`transferFrom` 的 `_to` 为合约地址的调用；`Transfer` 事件 value 很小却引起余额巨变。
