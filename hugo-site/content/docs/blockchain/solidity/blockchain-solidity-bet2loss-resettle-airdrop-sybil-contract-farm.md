---
id: blockchain-solidity-bet2loss-resettle-airdrop-sybil-contract-farm
title: 类 dice2win 博彩合约 settleBet 可重复结算且内含 AirdropCheck：批量 new 临时合约重复结算输掉的注单领空投并归集，过 10000000 余额门槛
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-resettle-bet-airdrop-sybil-contract-farm
tags:
- blockchain
- solidity
- ctf
- airdrop
- sybil
- access-control
- dice2win
- commit-reveal
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1399
  verified_at: '2026-12-20T01:05:23+08:00'
  notes: 已对照原文 blockchain 段合约源码与 EXP 核对：ERC20.transfer 不调 AirdropCheck、placeBet/settleBet 开头调 AirdropCheck、settleBet 无已结算标记可重复调用（250 区块窗口）、空投 1000、输注单仅由调用者转 1 wei 给原 gambler、KongTouBot 转 900 给主地址、PayForFlag 需 balances>10000000、lockedInBets 每次重复扣减 uint128 回绕均一致；已把正文/PoC 中合约标识符改为 BetGame 以去除题名（卡片 id 中的题名段无改名工具且不新增卡，保留）；未链上复现。
url: /docs/blockchain/solidity/blockchain-solidity-bet2loss-resettle-airdrop-sybil-contract-farm/
draft: false
kb_aliases:
- settleBet 重复结算领空投
- AirdropCheck 空投薅羊毛
- 临时合约批量领空投
- 新合约地址领空投归集
- dice2win 空投漏洞
- 重复 settleBet 触发空投
---

## 一句话结论

类 dice2win 的博彩代币合约把按地址首次发放的空投 `AirdropCheck()` 放进 `settleBet(reveal)`（`transfer()` 里没有），且 `settleBet` 对同一 `reveal`/`commit` 的注单不设「已结算」标记、允许反复调用：拿庄家一笔**输**的开奖交易里的 `reveal` 反复调 `settleBet`——每个新地址调用者立刻得到 1000 空投（输的注单只按 1 wei 从调用者转给原 gambler），随后 `transfer(attack, 900)` 归集。攻击者批量 `new` 临时合约（每个构造时调一次 `settleBet(reveal)` 领 1000、再把 900 转给主地址），50 个/笔刷到 `balances[msg.sender] > 10000000` 后调 `PayForFlag(b64email)`。

## 原理

- **合约结构**：`ERC20`（`balances`/`transfer`，transfer 不含 AirdropCheck）+ `B2GBToken`（`_airdropAmount = 1000`，`AirdropCheck()`：`if (!initialized[msg.sender]) { initialized[msg.sender] = true; balances[msg.sender] = 1000; _totalSupply += 1000; }`）+ `BetGame`（placeBet / settleBet / PayForFlag）。
- **空投挂在可被重复调用的结算函数上**：`placeBet` 和 `settleBet` 开头都调 `AirdropCheck()`，`transfer` 不调。`settleBet(uint reveal)`：`commit = uint(keccak256(abi.encodePacked(reveal)))` → `bet = bets[commit]` → 要求 `block.number > placeBlockNumber` 且 `<= placeBlockNumber + 250` → `settleBetCommon(bet, reveal)`。全程没有「该注单已结算」的标记（settleBetCommon 也不清空 bet），同一 reveal 可被反复 settle。
- **空投按 msg.sender 发**：`settleBet` 里的 `AirdropCheck()` 看的是 `msg.sender`——攻击者用尚未出现过的地址来调 settleBet 就能白拿 1000；批量 `new` 临时合约（每个都是新地址）各调一次即各领一份。
- **结算的转账是「调用者转给下注者」**：`settleBetCommon` 里 `sendFunds(gambler, diceWin == 0 ? 1 wei : diceWin, diceWin)`，`sendFunds` 调的是内部 `transfer(beneficiary, amount)`，`msg.sender` 仍是 settleBet 的调用者（临时合约）。所以要挑一笔**输**的注单（`dice = uint(keccak256(reveal, placeBlockNumber)) % modulo != mask` → diceWin == 0）：只从临时合约扣 1 wei 给原 gambler，临时合约剩 999；若挑中赢的注单，diceWin = betnumber*modulo 超过 1000 会让 transfer 的 SafeMath sub revert（或把空投转走）。
- **250 区块窗口**：`require(block.number <= placeBlockNumber + 250)` 要求从原 placeBet 起 250 个区块内复放；所以 reveal 得从「庄家最近的开奖交易」（settleBet 交易参数）里找并在窗口内批量刷。
- **从 1000 到 10,000,000**：`PayForFlag` 要求 `balances[msg.sender] > 10000000`。临时合约拿到空投后执行 `victimContract.transfer(attack, 900)`，把 999 里的 900 转给攻击者主地址（留 99）。EXP 里 `BetGameEXP` 每笔交易 `for i<50 new KongTouBot(...)`（50×900 = 45,000/笔），`attack(num)` 可反复调；原文建议用 geth + web3.js 批量发交易，别用 metamask 手动点。
- **附带**：每次重复 `settleBetCommon` 还会再执行一次 `lockedInBets -= uint128(diceWinAmount)`（Solidity 0.4 uint128 无 SafeMath、下溢回绕），说明重复结算完全没被状态拦住。
- **为什么是漏洞**：空投只按地址做一次性限制（`initialized[msg.sender]`），而领取入口是任何地址都能 new 出临时合约来调用的公开函数；「一人一次」防女巫形同虚设。

## 触发条件

- 博彩/空投合约把按地址发放的空投（AirdropCheck 之类）挂在任何人可重复调用的公开函数里（如 settleBet），常规入口 `transfer` 不设同样限制；
- 该函数对同一注单/commit 无「已结算」状态，可重复调用；
- 存在一笔可复放、结果为「输/返还额极小」的已结算注单（reveal 可从链上交易读出），且仍在可结算窗口内（如 250 区块）；
- 攻击者能从链上浏览器读到合约源码与历史交易（开源、测试网）；
- 判奖函数（PayForFlag）只看余额是否过阈值，不查来源/时间。

## 利用步骤

1. 拿合约源码，确认 `ERC20.transfer` 无 AirdropCheck，而 placeBet / settleBet 开头调 `AirdropCheck()`，且 settleBet 可重复调用（无 settled 标记）。
2. 看庄家（或任一玩家）最近的 settleBet 交易，取其参数 `reveal`；用 `commit = uint(keccak256(abi.encodePacked(reveal)))` 找到 `bets[commit]` 的 `placeBlockNumber`、`betnumber`、`modulo`、`mask`，算 `dice = uint(keccak256(abi.encodePacked(reveal, placeBlockNumber))) % modulo`，确认 `dice != mask`（输的注单，diceWin = 0），且当前 `block.number <= placeBlockNumber + 250`。
3. 写攻击合约：`BetGameEXP.attack(num)` 循环 `new KongTouBot(victim, msg.sender)`；`KongTouBot` 构造函数里 `victimContract.settleBet(reveal)`（自己拿 1000 空投、付 1 wei）→ `victimContract.transfer(attack, 900)`。
4. 用 geth + web3.js 在窗口内批量发 `attack(50)`，累积到 `balances[攻击者地址] > 10000000`。
5. 调 `PayForFlag(b64email)`，触发 `GetFlag` 事件，按规则提交邮箱/领 flag。

## PoC

```solidity
pragma solidity ^0.4.24;

interface IBetGame {
    function settleBet(uint reveal) external;
    function transfer(address _to, uint _value) external returns (bool);
    function PayForFlag(string b64email) external payable returns (bool);
}

contract KongTouBot {
    constructor(address victim, address attack) public payable {
        IBetGame victimContract = IBetGame(victim);
        victimContract.settleBet(47080097);   // 庄家输掉的注单 reveal（取自链上 settleBet 交易参数）
        victimContract.transfer(attack, 900); // 把空投里的 900 转给主地址
    }
}

contract BetGameEXP {
    address constant VICTIM = 0x006b9bc418e43e92cf8d380c56b8d4be41fda319;
    function attack(uint num) public {
        for (uint i = 0; i < num; i++) {
            new KongTouBot(VICTIM, msg.sender);   // 每个新合约地址各领一份 1000 空投
        }
    }
}
```

```javascript
// web3.js 批量发 attack(50)，直到 balances[attacker] > 10000000 再 PayForFlag
await exp.methods.attack(50).send({from: attacker, gas: 6000000});
await token.methods.PayForFlag(b64email).send({from: attacker});
```

## 变体与关联

- 同类「空投按地址一次性、可用批量新合约地址女巫薅」：[[blockchain-solidity-transfer-initialize-auto-airdrop-new-contract-sybil-farm]]（空投写在 transfer/transferFrom 里对 msg.sender 与 _to 都发 → 循环 new 临时合约归集）、[[blockchain-solidity-address-once-limit-new-subcontract-sybil-farm]]（每地址一次性限额用循环 new 子合约绕过）。
- 类 dice2win 博彩合约的其它攻击面：placeBet 的 secretSigner 签名校验（ecrecover）、commit-reveal + blockhash 随机数预测、结算状态清理缺失；随机数预测同族见 [[blockchain-solidity-ggbank-goodluck-blocknumber-keccak-predict-race-address-pattern]]。
- 边界：若 settleBet 置已结算标记（如清 bet.gambler 或 settled 标志）或空投只允许 EOA（`require(msg.sender == tx.origin)`）则失效；窗口过期（>250 区块）或选中注单 dice==mask（赢）会让 settleBet 因 transfer 余额不足 revert；`initialized` 按地址记，同一地址只能领一次（每 Bot 需新地址）。

## 检测与防御

- 检测：审计空投/奖励发放（AirdropCheck/claim）是否按 `msg.sender` 一次性发放却能被「任何人都能创建的新地址」经公开入口触发；结算函数有没有 settled 标记、注单结算后是否失效；照搬 dice2win 的 commit-reveal 合约是否漏了状态清理；链上监控同一 reveal 被多笔交易重复 settle。
- 防御：结算函数加 one-shot 标记（结算后清空 bet 或置 settled）并限制同一注单只结算一次；空投绑定 EOA（`require(msg.sender == tx.origin)`）或加身份/经济门槛并只给 EOA 一次；不要把发币逻辑混进可重复调用的结算路径；`lockedInBets` 扣减与 `bet` 清理保持一致，避免重复扣减/下溢。
